#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Uploaded-log privacy: diagnostics never republish matched secret bytes.

When a canary finds a forbidden value, the failure record reports the field,
the byte offset and a redacted marker -- never the matched bytes. The release
body uploads its stdout/stderr logs on failure, so every checker message on
that path renders untrusted values through red(). These tests plant the real
fixture PIN/identity bytes, run the production checkers exactly as the
workflow does, and byte-search the produced log files.
"""
import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.dont_write_bytecode = True
from _loader import load_path

capture_checker = load_path(ROOT / "scripts/check-capture-evidence.py", "capture_evidence")
canary_checker = load_path(ROOT / "scripts/check-canary-evidence.py", "canary_evidence")
fixtures = load_path(ROOT / "tests/python/test_canary_evidence.py", "canary_fixtures")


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


def run_scan_cli(artifact, directory, tag):
    """Run the final artifact privacy scan exactly as the matrix does, to files."""
    stdout_log = directory / f"{tag}.stdout.log"
    stderr_log = directory / f"{tag}.stderr.log"
    driver = (
        "import runpy, sys\n"
        "module = runpy.run_path('scripts/check-canary-evidence.py')\n"
        "module['initialize'](64)\n"
        "module['assert_final_artifact_privacy']([sys.argv[1]])\n"
    )
    with open(stdout_log, "wb") as out, open(stderr_log, "wb") as err:
        result = subprocess.run(
            [sys.executable, "-I", "-c", driver, str(artifact)],
            stdout=out, stderr=err, cwd=ROOT)
    return result.returncode, stdout_log.read_bytes(), stderr_log.read_bytes()


class CapturePrivacyRedactionTests(unittest.TestCase):
    maxDiff = 4096

    # -- red() rendering contract: type and shape, never bytes. --

    def test_red_renders_none_and_bool_literally(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.red(None), "None")
                self.assertEqual(checker.red(True), "True")
                self.assertEqual(checker.red(False), "False")

    def test_red_renders_narrow_ints_literally(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.red(0), "0")
                self.assertEqual(checker.red(3), "3")
                self.assertEqual(checker.red(-5), "-5")
                self.assertEqual(checker.red(2 ** 20 - 1), str(2 ** 20 - 1))
                self.assertEqual(checker.red(-(2 ** 20 - 1)), str(-(2 ** 20 - 1)))

    def test_red_marks_wide_ints(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.red(2 ** 20), "<int>")
                self.assertEqual(checker.red(-(2 ** 20)), "<int>")
                self.assertEqual(checker.red(4242424), "<int>")
                self.assertEqual(checker.red(0xDEADBEEFCAFEBABE), "<int>")
                self.assertEqual(checker.red(2 ** 64), "<int>")

    def test_red_marks_floats(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.red(1.5), "<float>")

    def test_red_marks_strings_by_length(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.red("profile"), "<str len=7>")
                self.assertEqual(checker.red(""), "<str len=0>")

    def test_red_marks_bytes_by_length(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.red(b"abc"), "<bytes len=3>")

    def test_red_marks_dicts_by_key_count(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.red({"a": 1, "b": 2}), "<dict keys=2>")

    def test_red_marks_sequences_by_length(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.red([1, 2, 3]), "<list len=3>")
                self.assertEqual(checker.red((1,)), "<tuple len=1>")
                self.assertEqual(checker.red({1, 2}), "<set len=2>")

    def test_red_marks_other_types_by_name(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.red(type("X", (), {})()), "<X>")

    def test_red_agrees_across_both_checkers(self):
        corpus = [None, True, 0, 7, -9, 2 ** 20, 1.5, "s", b"b",
                  {"k": "v"}, [1], (2,), {3}]
        for value in corpus:
            with self.subTest(value=value):
                self.assertEqual(capture_checker.red(value), canary_checker.red(value))

    # -- Planted secrets never reach the uploaded log files. --

    def test_clean_capture_passes_control(self):
        with tempfile.TemporaryDirectory() as directory:
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", build_profile_document(),
                Path(directory), "control")
        self.assertEqual(code, 0, stderr.decode()[-500:])
        self.assertEqual(stdout, b"")
        self.assertEqual(stderr, b"")

    def test_dict_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            selection = document["evidence"]["interface_selection"]
            selection["leak"] = secret
            keys = len(selection)
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "dict-leak")
        self.assertEqual(code, 1)
        text = stderr.decode("utf-8", "replace")
        self.assertIn(f"interface_selection key set: <dict keys={keys}>", text)
        self.assertNotIn(secret, text)
        self.assertNotIn(pin, stdout + stderr)

    def test_scalar_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            document["evidence"]["slots"] = secret
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "scalar-leak")
        self.assertEqual(code, 1)
        text = stderr.decode("utf-8", "replace")
        self.assertIn(f"invalid slots: <str len={len(secret)}>", text)
        self.assertNotIn(secret, text)
        self.assertNotIn(pin, stdout + stderr)

    def test_surface_pin_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            artifact = directory / "evil.json"
            artifact.write_bytes(b'{"note": "prefix-' + pin + b'-suffix"}\n')
            code, stdout, stderr = run_scan_cli(artifact, directory, "surface-pin")
        self.assertEqual(code, 1)
        text = stderr.decode("utf-8", "replace")
        self.assertIn("ordinary pointer canaries leaked:", text)
        self.assertIn("['PIN']", text)
        self.assertNotIn(pin, stdout + stderr)

    def test_identity_absent_with_typed_record(self):
        identities = canary_checker.LOADER_PAUSE_IDENTITIES
        value = str(identities["child_pid"]).encode()
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            content = b'{"note": "pad-' + value + b'-pad"}\n'
            artifact = directory / "evil-id.json"
            artifact.write_bytes(content)
            code, stdout, stderr = run_scan_cli(artifact, directory, "identity")
        self.assertEqual(code, 1)
        text = stderr.decode("utf-8", "replace")
        match = re.search(
            r"([\w./-]+\.json) published loader/pause identity (\w+) at offset (\d+) "
            r"\(value redacted\)", text)
        self.assertIsNotNone(match, text[-500:])
        self.assertEqual(match.group(2), "child_pid")
        self.assertEqual(int(match.group(3)), content.find(value))
        self.assertNotIn(value, stdout + stderr)

    def test_trace_line_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            line = b"GARBAGE-" + pin + b"-LINE\n"
            artifact = directory / "evil.output"
            artifact.write_bytes(b"CAPTURE privacy=allowlisted\n" + line)
            code, stdout, stderr = run_scan_cli(artifact, directory, "trace-line")
        self.assertEqual(code, 1)
        text = stderr.decode("utf-8", "replace")
        self.assertIn(
            f"rendered an unfrozen trace line: <str len={len(line) - 1}>",
            text)
        self.assertNotIn(pin, stdout + stderr)


if __name__ == "__main__":
    unittest.main()
