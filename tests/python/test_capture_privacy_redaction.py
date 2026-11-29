#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Uploaded-log privacy: a canary failure emits exactly one fixed message.

When any privacy canary fails, nothing derived from the capture is
uploaded or printed: no diagnostics, no keys, no counts objects, no event
text. Every checker CLI routes all failure output through the single
emit_privacy_failure() function, which prints exactly
'privacy canary failed: <N> hits in <M> files; diagnostics withheld'
with code-formatted integers and exits nonzero. Pass output is audited
print by print (see the emit-site pin test); nothing else may write.
These tests plant the real fixture PIN/identity bytes as a value, an
unexpected key, a nested key path, rv_counts keys, non-ASCII text and a
digit string, run the production checkers exactly as the workflow does,
and byte-search every produced log file for zero hits.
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


def run_scan_cli(artifact, directory, tag):
    """Run the final artifact privacy scan through the production emit path."""
    stdout_log = directory / f"{tag}.stdout.log"
    stderr_log = directory / f"{tag}.stderr.log"
    driver = (
        "import runpy, sys\n"
        "sys.path.insert(0, 'scripts')\n"
        "module = runpy.run_path('scripts/check-canary-evidence.py')\n"
        "module['initialize'](64)\n"
        "from _canary_emit import emit_privacy_failure\n"
        "try:\n"
        "    module['assert_final_artifact_privacy']([sys.argv[1]])\n"
        "except Exception:\n"
        "    emit_privacy_failure()\n"
    )
    with open(stdout_log, "wb") as out, open(stderr_log, "wb") as err:
        result = subprocess.run(
            [sys.executable, "-I", "-c", driver, str(artifact)],
            stdout=out, stderr=err, cwd=ROOT)
    return result.returncode, stdout_log.read_bytes(), stderr_log.read_bytes()


class CapturePrivacyRedactionTests(unittest.TestCase):
    maxDiff = 4096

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

    def test_key_path_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            artifact = directory / "evil-path.output"
            artifact.write_bytes(
                json.dumps({"outer": {"pause_" + pin.decode("ascii"): 1}}).encode() + b"\n")
            code, stdout, stderr = run_scan_cli(artifact, directory, "key-path")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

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

    def test_surface_pin_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            artifact = directory / "evil.json"
            artifact.write_bytes(b'{"note": "prefix-' + pin + b'-suffix"}\n')
            code, stdout, stderr = run_scan_cli(artifact, directory, "surface-pin")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

    def test_identity_absent_from_logs(self):
        identities = canary_checker.LOADER_PAUSE_IDENTITIES
        value = str(identities["child_pid"]).encode()
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            artifact = directory / "evil-id.json"
            artifact.write_bytes(b'{"note": "pad-' + value + b'-pad"}\n')
            code, stdout, stderr = run_scan_cli(artifact, directory, "identity")
        self.assert_fixed_failure(code, stdout, stderr, [value])

    def test_trace_line_leak_absent_from_logs(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            line = b"GARBAGE-" + pin + b"-LINE\n"
            artifact = directory / "evil.output"
            artifact.write_bytes(b"CAPTURE privacy=allowlisted\n" + line)
            code, stdout, stderr = run_scan_cli(artifact, directory, "trace-line")
        self.assert_fixed_failure(code, stdout, stderr, [pin])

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
    # both checkers' __main__ handlers emit only the fixed message (pinned
    # structurally below), which the byte-search tests above verify.

    def test_emit_sites_pinned(self):
        for rel, expected in _EMIT_PIN.items():
            with self.subTest(rel=rel):
                self.assertEqual(_emit_sites(rel), expected)
        with self.subTest(rel="scripts/check-capture-evidence.py"):
            self.assertEqual(_capture_print_shapes(), [])

    def test_handlers_emit_only_fixed_message(self):
        for rel in ("scripts/check-capture-evidence.py",
                    "scripts/check-canary-evidence.py"):
            with self.subTest(rel=rel):
                self.assertEqual(_handler_violations(rel), [])

    def test_no_traceback_or_raw_stream_writes(self):
        for rel in _EMIT_PIN:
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
        # Exit codes only (0 pass, 2 usage); failures exit via emit_privacy_failure.
        ("<module>", "exit", "SystemExit(code)"): 1,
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


def _handler_violations(rel):
    """Both checkers' __main__ must emit only via emit_privacy_failure."""
    tree = ast.parse((ROOT / rel).read_text())
    problems = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.If) and len(node.body) >= 1):
            continue
        test = node.test
        if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
                and test.left.id == "__name__"):
            continue
        for stmt in ast.walk(node):
            if isinstance(stmt, ast.Call) and isinstance(stmt.func, ast.Name) \
                    and stmt.func.id == "print":
                problems.append(f"{rel}: print in __main__ handler")
        found_emit = any(
            isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
            and sub.func.id == "emit_privacy_failure"
            for sub in ast.walk(node))
        if not found_emit:
            problems.append(f"{rel}: __main__ never calls emit_privacy_failure")
        handlers = [n for n in ast.walk(node) if isinstance(n, ast.ExceptHandler)]
        for handler in handlers:
            if handler.type is not None and not (
                    isinstance(handler.type, ast.Name) and handler.type.id == "Exception"):
                problems.append(f"{rel}: __main__ catches non-Exception")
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
