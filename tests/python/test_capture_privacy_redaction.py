#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Uploaded-log privacy: diagnostics never republish matched secret bytes.

When a canary finds a forbidden value, the failure record reports the field,
the byte offset and a redacted marker -- never the matched bytes. The release
body uploads its stdout/stderr logs on failure, so checker diagnostics are
allowlisted, not merely redacted per site: values render by shape through
red(), field names render only from the fixed schema vocabulary through
field_name()/key_names(), and each CLI installs allowlist streams so no
token outside the checker's own vocabulary (plus plain counts) can reach
stdout/stderr at all. An AST self-check below fails if any message site
bypasses those helpers or any entry point stops installing the streams.
These tests plant the real fixture PIN/identity bytes in a value, a dict
value, an unexpected key, a nested key path, the selected_detail event
field and a trace line, run the production checkers exactly as the
workflow does, and byte-search the produced log files.
"""
import ast
import copy
import io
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


# --- Mechanical allowlist self-check -----------------------------------------
# Every interpolation in a diagnostic position (require message, assert
# message, raise argument, print argument) in the body-producing scripts
# must be provably safe: rendered through red()/field_name()/key_names(),
# an integer format spec (cannot render string bytes), len(), a constant,
# or a root on the trusted list below. Trusted roots are label/lane/key
# parameters fed only from literals and closed constant loops at every
# call site in these files; anything else must wrap. A bypass at any site
# (a raw {value}, {sorted(keys)}, {dict(x)} or a removed stream install)
# fails these checks before it can ship.

_SAFE_CALLS = {"red", "field_name", "key_names", "len"}
_INT_SPECS = {"x", "#x", "02x", "016x", "02d", "d"}

_DIAG_AUDITS = {
    "scripts/check-capture-evidence.py": {
        "trusted": {"label", "lane", "name", "key", "flag", "field", "side",
                    "group", "counter", "what", "ctype", "export", "vendor",
                    "index", "kind", "privacy", "detail", "discovery", "past"},
        "scoped": {("require", "message"), ("self_test", "error"),
                   ("self_test", "name"), ("self_test", "label"),
                   ("self_test", "lane"), ("self_test", "bad_snippet"),
                   ("run_transcription_drift_rows", "error"),
                   ("run_derivation_whitebox_rows", "error"),
                   ("exact_static_hint_split", "count"),
                   ("<module>", "line"), ("<module>", "error"),
                   ("apply_fixture_patches", "reason"),
                   ("matrix_fixture_bytes_match_live", "at"),
                   ("fixture_bytes_comparison_has_no_normaliser", "banned"),
                   ("fixture_bytes_comparison_has_no_normaliser", "found")},
        "stderr_funcs": {"<module>"},
    },
    "scripts/check-canary-evidence.py": {
        "trusted": {"label", "lane", "name", "key", "index", "path",
                    "family", "token", "mode", "expected", "leaks", "found",
                    "source", "surfaces"},
        "scoped": {("assert_retained_ring_records", "fault"),
                   ("require", "message"), ("require", "context"),
                   ("ring_records", "before"), ("ring_records", "after"),
                   ("check", "category"), ("check", "ring_name"),
                   ("__init__", "error"), ("main", "error"),
                   ("main", "control"),
                   ("assert_stopped_snapshot", "str"),
                   ("fixture_sentinels", "families"),
                   ("fixture_sentinels", "set"),
                   ("fixture_sentinels", "by_family"),
                   ("assert_target_oracle", "bits"),
                   ("assert_target_oracle", "aliases"),
                   ("assert_target_oracle", "maximum"),
                   ("assert_target_oracle", "actual"),
                   ("assert_target_oracle", "actual_maximum")},
        "stderr_funcs": {"main"},
    },
    "scripts/capture-stopped-canary.py": {
        "trusted": {"script", "line", "release", "row_id", "map_id",
                    "ready_seconds", "issue", "issues"},
        "scoped": {("main", "error"), ("main", "result"),
                   ("validate_inventory", "detail"),
                   ("_show_per_id", "row"),
                   ("run", "declared_kernel_label")},
        "stderr_funcs": {"report_failure_locations", "main"},
    },
}


def _root_of(node):
    while isinstance(node, (ast.Subscript, ast.Attribute)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _diag_violations(rel):
    cfg = _DIAG_AUDITS[rel]
    tree = ast.parse((ROOT / rel).read_text())
    problems = []

    def check_value(value, func, spec=None):
        if spec is not None:
            text = "".join(part.value for part in spec.values
                           if isinstance(part, ast.Constant))
            if text in _INT_SPECS:
                return
        if isinstance(value, ast.Constant):
            return
        if isinstance(value, (ast.BinOp, ast.Tuple, ast.List)):
            parts = value.elts if isinstance(value, (ast.Tuple, ast.List)) \
                else [value.left, value.right]
            for part in parts:
                check_value(part, func)
            return
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            if value.func.id in _SAFE_CALLS or (func, value.func.id) in cfg["scoped"]:
                return
            problems.append(f"{rel}:{value.lineno} call {value.func.id} in {func}")
            return
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) \
                and value.func.attr == "format":
            for arg in value.args:
                check_value(arg, func)
            return
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) \
                and value.func.attr in ("rstrip", "strip"):
            check_value(value.func.value, func)
            return
        if isinstance(value, ast.Call):
            problems.append(f"{rel}:{value.lineno} attr-call in {func}")
            return
        root = _root_of(value)
        if root in cfg["trusted"] or (func, root) in cfg["scoped"]:
            return
        if root is not None and root[:1].isupper():
            return
        problems.append(f"{rel}:{value.lineno} root {root} in {func}")

    class Visit(ast.NodeVisitor):
        def __init__(self):
            self.func = []

        def visit_FunctionDef(self, node):
            self.func.append(node.name)
            self.generic_visit(node)
            self.func.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def located(self, node):
            func = self.func[-1] if self.func else "<module>"
            if isinstance(node, ast.JoinedStr):
                for part in node.values:
                    if isinstance(part, ast.FormattedValue):
                        check_value(part.value, func, part.format_spec)
            else:
                check_value(node, func)

        def visit_Call(self, node):
            func = self.func[-1] if self.func else "<module>"
            f = node.func
            name = f.id if isinstance(f, ast.Name) else ""
            if name == "require" and len(node.args) >= 2:
                for arg in node.args[1:]:
                    self.located(arg)
            if name == "print":
                for arg in node.args:
                    self.located(arg)
                for keyword in node.keywords:
                    if keyword.arg == "file" and func not in cfg["stderr_funcs"]:
                        problems.append(
                            f"{rel}:{node.lineno} print(file=) in {func}")
            if isinstance(f, ast.Attribute) and f.attr == "write" \
                    and isinstance(f.value, ast.Name) and f.value.id == "sys":
                problems.append(f"{rel}:{node.lineno} sys stream write in {func}")
            self.generic_visit(node)

        def visit_Assert(self, node):
            if node.msg:
                self.located(node.msg)
            self.generic_visit(node)

        def visit_Raise(self, node):
            if isinstance(node.exc, ast.Call):
                fname = node.exc.func.id if isinstance(node.exc.func, ast.Name) else ""
                if fname != "SystemExit":
                    args = node.exc.args
                    if fname == "OSError" and len(args) > 1:
                        args = args[1:]  # errno slot, not a message
                    for arg in args:
                        self.located(arg)
            self.generic_visit(node)

    Visit().visit(tree)
    return problems


def _install_violations():
    problems = []
    capture = ast.parse((ROOT / "scripts/check-capture-evidence.py").read_text())
    installed = any(
        isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
        and getattr(stmt.value.func, "id", "") == "install_allowlisted_streams"
        for node in ast.walk(capture) if isinstance(node, ast.If)
        for stmt in node.body[:1])
    if not installed:
        problems.append("check-capture-evidence.py __main__ does not install streams first")
    canary = ast.parse((ROOT / "scripts/check-canary-evidence.py").read_text())
    for node in ast.walk(canary):
        if isinstance(node, ast.FunctionDef) and node.name == "main":
            first = node.body[0]
            if not (isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
                    and getattr(first.value.func, "id", "") == "install_allowlisted_streams"):
                problems.append("check-canary-evidence.py main() does not install streams first")
    stopped = ast.parse((ROOT / "scripts/capture-stopped-canary.py").read_text())
    for node in ast.walk(stopped):
        if isinstance(node, ast.FunctionDef) and node.name == "main":
            first = node.body[0]
            if not (isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
                    and getattr(first.value.func, "attr", "") == "install_allowlisted_streams"):
                problems.append("capture-stopped-canary.py main() does not install streams first")
    for rel in ("scripts/check-capture-evidence.py", "scripts/check-canary-evidence.py"):
        tree = ast.parse((ROOT / rel).read_text())
        found = False
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == "_AllowlistStream":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.FunctionDef) and sub.name == "write":
                        found = any(isinstance(n, ast.Call)
                                    and getattr(n.func, "id", "") == "allowlisted_text"
                                    for n in ast.walk(sub))
        if not found:
            problems.append(f"{rel} _AllowlistStream.write does not apply allowlisted_text")
    return problems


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

    # -- Allowlist units: field names, key sets, emit boundary. --

    def test_field_name_allows_only_schema_fields(self):
        pin = canary_checker.fixture_sentinels()["PIN"].decode("ascii")
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.field_name("name"), "name")
                self.assertEqual(checker.field_name(pin), "<redacted-field>")
                self.assertEqual(checker.field_name("pause_" + pin), "<redacted-field>")
                self.assertEqual(checker.field_name(7), "<redacted-field>")
                self.assertEqual(checker.field_name(None), "<redacted-field>")

    def test_key_names_redacts_unlisted_keys(self):
        pin = canary_checker.fixture_sentinels()["PIN"].decode("ascii")
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                rendered = checker.key_names({pin, "name"})
                self.assertNotIn(pin, rendered)
                self.assertIn("<redacted-field>", rendered)
                self.assertIn("name", rendered)

    def test_key_names_caps_long_sets(self):
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                rendered = checker.key_names({f"field_{i}" for i in range(40)})
                self.assertIn("+24 more", rendered)

    def test_allowlisted_text_keeps_summary_vocabulary(self):
        line = "capture evidence rejected: event_loss: want 0, got 3"
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                self.assertEqual(checker.allowlisted_text(line), line)

    def test_allowlisted_text_redacts_planted_tokens(self):
        pin = canary_checker.fixture_sentinels()["PIN"].decode("ascii")
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                filtered = checker.allowlisted_text(f"leaked {pin} at offset 14")
                self.assertNotIn(pin, filtered)
                self.assertIn("<redacted>", filtered)
                self.assertIn("14", filtered)

    def test_allowlist_stream_filters_split_writes(self):
        pin = canary_checker.fixture_sentinels()["PIN"].decode("ascii")
        for checker in (capture_checker, canary_checker):
            with self.subTest(checker=checker.__name__):
                sink = io.StringIO()
                stream = checker._AllowlistStream(sink)
                stream.write("value " + pin[:20])
                stream.write(pin[20:] + " end\n")
                stream.flush()
                self.assertNotIn(pin, sink.getvalue())
                self.assertIn("<redacted>", sink.getvalue())

    # -- Planted secrets in keys, key paths and the event field. --

    def test_key_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            document["evidence"][secret] = 1
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "key-leak")
        self.assertEqual(code, 1)
        text = stderr.decode("utf-8", "replace")
        self.assertIn("unexpected evidence keys: missing=[], extra=[<redacted-field>]", text)
        self.assertNotIn(secret, text)
        self.assertNotIn(pin, stdout + stderr)

    def test_key_path_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            artifact = directory / "evil-path.output"
            artifact.write_bytes(
                json.dumps({"outer": {"pause_" + pin.decode("ascii"): 1}}).encode() + b"\n")
            code, stdout, stderr = run_scan_cli(artifact, directory, "key-path")
        self.assertEqual(code, 1)
        text = stderr.decode("utf-8", "replace")
        self.assertIn("publishes loader/pause identity $.<redacted-field>.<redacted-field>", text)
        self.assertNotIn(pin, stdout + stderr)

    def test_event_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            document = build_profile_document()
            document["evidence"]["selected_detail"] = {"events": [{"event": secret}]}
            code, stdout, stderr = run_canary_cli(
                "default-safe-profile", document, Path(directory), "event-leak")
        self.assertEqual(code, 1)
        text = stderr.decode("utf-8", "replace")
        self.assertIn(f"unknown selected_detail event: <str len={len(secret)}>", text)
        self.assertNotIn(secret, text)
        self.assertNotIn(pin, stdout + stderr)

    # -- Mechanical self-check: no site bypasses the allowlist. --

    def test_diag_sites_route_through_allowlist(self):
        for rel in _DIAG_AUDITS:
            with self.subTest(rel=rel):
                self.assertEqual(_diag_violations(rel), [])

    def test_streams_installed_at_every_entry(self):
        self.assertEqual(_install_violations(), [])


if __name__ == "__main__":
    unittest.main()
