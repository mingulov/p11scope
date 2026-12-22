#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The fake-sudo contract: one shared decision, no hand-rolled matchers.

tests/python/fake_sudo.py is the only place that may match reclaim
operands. This suite pins its templates to scripts/lib.sh, exercises
decide() directly, and scans the tests tree, the script self-test
stubs and the Rust harnesses: every sudo fake must route through the
helper or sit in SUDO_SITES below with its evidence, and every
operand-matching construct outside the helper must sit in
OPERAND_PINS; anything else fails.
"""
import contextlib
import hashlib
import io
import os
import pathlib
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources

HELPER = ROOT / "tests/python/fake_sudo.py"
LIB_SH = ROOT / "scripts/lib.sh"
SELF = Path(__file__).resolve()
_PART_NAME = re.compile(r"part_\d+\.rs")

# Operand-matching spellings forbidden outside the helper (quoted
# commands, shell case arms and comparisons; bare method calls like
# Path.chmod and fixture setup lines are not matching).
NO_MATCH = ("\"chown\"", "'chown'", "\"chmod\"", "'chmod'",
            "chown)", "chmod)", "= chown", "= chmod")

# (path, anchor, kind, must, must_not, window): every flagged line
# must sit within 8 lines of a table anchor in the same file; the
# window around each anchor occurrence must contain every `must`
# string and none of the `must_not` strings. HELPER rows additionally
# require the file to embed the helper and call decide().
SUDO_SITES = [
    ("tests/python/test_release_matrix_contract.py",
     "_FAKE_SUDO_HELPER = ", "helper", (), (), 0),
    ("tests/python/test_release_matrix_contract.py",
     "OBJECT_EXTERNALS = _FAKE_SUDO_HELPER", "helper", (), (), 0),
    ("tests/python/test_release_matrix_contract.py",
     "_MIXED_DISPATCH_SUDO_DRIVER = ", "helper", (), (), 0),
    ("tests/python/test_release_matrix_contract.py",
     "_MIXED_DISPATCH_SUDO = (", "helper", (), (), 0),
    ("tests/python/test_release_matrix_contract.py",
     "(tools / \"sudo\").write_text(_MIXED_DISPATCH_SUDO)", "helper", (), (), 0),
    ("tests/python/test_release_matrix_contract.py",
     "sudo.write_text(_MIXED_DISPATCH_SUDO)", "helper", (), (), 0),
    ("tests/python/test_release_matrix_contract.py",
     "+ OBJECT_EXTERNALS); sudo.chmod", "helper", (), (), 0),
    ("tests/python/test_release_matrix_contract.py",
     "wrapper.write_text(\"#!\" + sys.executable + \"\\n\" + OBJECT_EXTERNALS)",
     "helper", (), (), 0),
    ("tests/python/test_release_matrix_contract.py",
     "assert kind == \"sudo\", kind", "helper", (), (), 0),
    ("tests/python/test_release_matrix_contract.py",
     "dispatch.write_text(\"#!\" + sys.executable + \"\\n\" + OBJECT_EXTERNALS)",
     "helper", (), (), 0),
    ("tests/python/test_dual_build_callers.py",
     "_FAKE_SUDO_RENDER = runpy.run_path(", "rendered", (), (), 0),
    ("tests/python/test_dual_build_callers.py",
     "sudo.write_text(_FAKE_SUDO_RENDER(", "rendered", (), (), 0),
    ("tests/python/test_dual_build_callers.py",
     "sudo.write_text('#!/bin/sh\\nexec \"$@\"\\n')", "passthrough",
     ("exec ",), NO_MATCH, 4),
    ("tests/python/test_dual_build_callers.py",
     "elif kind == \"sudo\":", "passthrough",
     ("os.execvp(arguments[0], arguments)",), NO_MATCH, 12),
    ("tests/python/test_canary_observer_verbosity.py",
     "_FAKE_SUDO_HELPER = ", "helper", (), (), 0),
    ("tests/python/test_canary_observer_verbosity.py",
     "_CANARY_SUDO_DRIVER = ", "helper", (), (), 0),
    ("tests/python/test_canary_observer_verbosity.py",
     "(self.bin / \"sudo\").symlink_to(\"sudo-stub.py\")", "helper", (), (), 0),
    ("tests/python/test_canary_observer_verbosity.py",
     "sudo_stub.write_text(", "helper", (), (), 0),
    ("tests/python/test_container_cells.py",
     "(self.tools / \"sudo\",", "passthrough",
     ("exec ",), NO_MATCH, 8),
    ("tests/python/test_container_image_cell.py",
     "bindir / \"sudo\",", "passthrough",
     ("exec ", "FAKE_CALLS"), NO_MATCH, 8),
    ("tests/python/test_docker_runtime_workflow.py",
     "if name == \"sudo\":", "passthrough",
     ("os.execvp(args[1], args[1:])",), NO_MATCH, 10),
    ("tests/python/test_ia32_lifecycle.py",
     "shutil.copyfile(ROOT_FIXTURES / \"sudo\", self.mock_sudo)", "copy",
     ("ROOT_FIXTURES / \"sudo\"",), (), 0),
    ("tests/python/test_kubernetes_runtime.py",
     "elif tool == \"sudo\":", "scoped",
     ("bpftool", "\"doctor\" in args"), NO_MATCH, 14),
    ("tests/python/test_kubernetes_runtime_workflow.py",
     "sudo.write_text(\"#!/bin/sh\\nexit 0\\n\")", "scoped",
     ("exit 0",), NO_MATCH, 4),
    ("tests/python/test_prepared_abi_driver.py",
     "shutil.copy2(self.bin / \"fake-sudo.py\", self.bin / \"sudo\")", "copy",
     ("fake-sudo.py",), (), 0),
    ("tests/python/test_prepared_release_drivers.py",
     "fixture.template(str(NATIVE / \"sudo.sh.in\"), fixture.fake_bin / \"sudo\"",
     "copy", ("sudo.sh.in",), (), 0),
    ("tests/python/test_release_build_jobs.py",
     "(fixture.fake_bin / \"sudo\").write_text(\"#!/bin/sh\\nexit 0\\n\")", "scoped",
     ("exit 0",), NO_MATCH, 4),
    ("tests/python/test_residual_gates.py",
     "sudo.write_text(textwrap.dedent(\"\"\"\\", "passthrough",
     ("exec ",), NO_MATCH, 16),
    ("tests/python/test_residual_gates.py",
     "sudo.write_text('#!/bin/sh\\n[ \"$1\" = -n ] && shift\\nexec \"$@\"\\n')",
     "passthrough", ("exec ",), NO_MATCH, 4),
    ("tests/python/test_root_recorded_launcher.py",
     "shutil.copyfile(FIXTURES / \"sudo\", self.bin / \"sudo\")", "copy",
     ("FIXTURES / \"sudo\"",), (), 0),
    ("tests/python/test_system_scope_measure_launch.py",
     "fake_sudo.write_text(", "passthrough",
     ("exec ",), NO_MATCH, 18),
    # Scenario shims that execute real argv (shell background-exec or
    # python Popen+wait per site); the receipt flows assert the launches.
    ("tests/python/test_system_scope_receipt.py",
     "fake_sudo.write_text(", "passthrough",
     (), NO_MATCH, 18),
    ("tests/python/test_upgrade_regenerate.py",
     "STUB_SUDO = \"\"\"#!/bin/sh", "scoped",
     ("chown) exit 0",),
     ("-R", "u+rwX", "\"chmod\"", "'chmod'", "chmod)", "= chmod"), 14),
    ("tests/python/test_upgrade_regenerate.py",
     "(bin / \"sudo\").write_text(STUB_SUDO", "scoped",
     ("STUB_SUDO",), (), 0),
    ("tests/fixtures/abi-routing/fail-ack.py",
     "if Path(sys.argv[0]).name == \"sudo\":", "passthrough",
     ("subprocess.run(arguments",), NO_MATCH, 12),
    ("tests/fixtures/release-seal/fixture.py",
     "self.template(\"sudo.sh.in\", self.fake_bin / \"sudo\"", "copy",
     ("sudo.sh.in",), (), 0),
    ("scripts/bench-v070-overhead.sh",
     "$SELF_TEST_WORK/fake-sudo", "passthrough",
     ("exec ",), NO_MATCH, 8),
    ("tests/fixtures/lane13-evidence/dispatch.sh",
     "sudo)", "scoped",
     ("exec ",), NO_MATCH, 30),
    ("tests/artifact_contracts.rs",
     "fn task7_tripwire_bin", "refuser",
     ("\"sudo\",", "exit 97"), NO_MATCH, 30),
    ("tests/artifact_contracts.rs",
     "receipt_finalize invokes bare {tool} instead of its pinned path",
     "assertion", ("\"sudo\",",), (), 12),
    ("tests/artifact_contracts.rs",
     "create unconditional Task 4 command tripwires", "refuser",
     ("\"sudo\",", "exit 97"), NO_MATCH, 30),
    ("tests/artifact_contracts.rs",
     ".env(\"SUDO\", guard.path().join(\"sudo\"))", "use",
     ("guard.path()",), (), 4),
    ("tests/artifact_contracts.rs",
     "[ \"${1-}\" = \"-n\" ] && shift", "passthrough",
     ("\"sudo\",", "exec \"$@\""), NO_MATCH, 12),
    ("tests/artifact_contracts.rs",
     "Some(\"sudo\") => {", "assertion",
     ("args = &args[1..];",), (), 20),
    ("tests/cross_command_help.rs",
     "strip_prefix(&[\"sudo\"])", "assertion", (), (), 0),
    ("scripts/attach-pod.sh",
     "cat > \"$stub/sudo\" <<'EOF'", "passthrough",
     ("exec ",), NO_MATCH, 8),
    ("scripts/docker-copyup-changed-e2e.sh",
     "cat > \"$stub/sudo\" <<'EOF'", "passthrough",
     ("exec ",), NO_MATCH, 8),
    ("scripts/docker-shared-layer-e2e.sh",
     "cat > \"$stub/sudo\" <<'EOF'", "passthrough",
     ("exec ",), NO_MATCH, 8),
    ("scripts/late-provider-negative.sh",
     "cat > \"$stub/sudo\" <<'EOF'", "passthrough",
     ("exec ",), NO_MATCH, 8),
    ("tests/python/test_demo_container_scope_kind.py",
     "STUB_SUDO = \"\"\"#!/bin/sh", "passthrough",
     ("exec ",), NO_MATCH, 4),
    ("tests/python/test_docker_e2e_cleanup.py",
     "STUB_SUDO = \"\"\"#!/bin/sh", "passthrough",
     ("exec ",), NO_MATCH, 4),
]

# Whole-file-pinned tiny sudo fixtures: any edit fails loudly.
PINNED_FIXTURES = {
    "tests/fixtures/oracle-lifecycle/sudo":
        "c0eae308c7e0daf7aec1227154a1455f216ef9b458d886d845703939d51946ea",
    "tests/fixtures/root-recorded-launcher/sudo":
        "a4e9e1769edc26028b809f0615e24729f25b67ad7a605dcc3677d79d80eb9635",
    "tests/fixtures/lane02-prepared-dependencies/fake-sudo.py":
        "443dbd1f5af8a28d5d392028d8a4497894be73e9558409e708f6e66c06ff28a0",
    "tests/fixtures/prepared-abi-driver/fake-sudo.py":
        "52b105938ecaad1d6aa137533e3348c4d7a1b781ccad09dcf5714d363b6e183a",
    "tests/fixtures/prepared-four-callers/fake-sudo.py":
        "861eefdd349e894aa51c975205fc2576d4a751254f351d6abf2ca22b99d90f4e",
    "tests/fixtures/capability-prepared-dependencies/sudo.py":
        "b35ddf6f1bd703b047e6f2fe246ece9f5dbdca562c9c7b1ea519b62a3f880db8",
    "tests/fixtures/prepared-release-drivers/sudo.sh.in":
        "57634951662a332c644514e98fc8237a82c6dc274ae548a752237920548557d9",
    "tests/fixtures/release-seal/sudo.sh.in":
        "8aa58b39091a6d4547c179f8dd522b1d6b20a3eb1c5925705308863b227aea7e",
}

# (path, substring): operand-matching constructs allowed outside the
# helper because they pin logged argv, enumerate modes, or allowlist
# tool names instead of deciding on sudo argv.
OPERAND_PINS = [
    ("tests/python/test_container_image_cell.py",
     "chmod_call = f\"sudo -n chmod -R u+rwX {rec}\""),
    ("tests/python/test_release_matrix_contract.py",
     "variants += [(n, \"chmod\") for n in names]"),
    ("tests/python/test_release_matrix_contract.py",
     "path.chmod(0 if how == \"chmod\" else 0o644)"),
    ("tests/fixtures/prepared-container-driver/build-budget-probe.py",
     "elif name not in (\"mkdir\", \"cp\", \"apk\", \"cat\", \"chown\"):"),
    # Matrix refusal vocabulary, not the helper's refusal constant.
    ("tests/python/test_public_matrix.py",
     "| assemble.REFUSAL_CODES)"),
    ("scripts/assemble-system-scope-matrix.py",
     "REFUSAL_CODES = frozenset({\"capacity\", \"attach-slot\", \"unreadable\","),
    ("scripts/assemble-system-scope-matrix.py",
     "_require_enum(reason, REFUSAL_CODES, path)"),
]

_FLAG = re.compile(
    r"/\s*[\"']sudo[\"']"
    r"|STUB_SUDO|OBJECT_EXTERNALS|_MIXED_DISPATCH_SUDO|_CANARY_SUDO"
    r"|_FAKE_SUDO_RENDER|_FAKE_SUDO_HELPER"
    r"|sudo-stub|fake-sudo|sudo\.sh"
    r"|\b(kind|tool|name)\s*==\s*[\"']sudo[\"']"
    r"|sys\.argv\[0\]\)?\.name\s*==\s*[\"']sudo[\"']"
    r"|assert\s+kind\s*==\s*[\"']sudo[\"']"
    r"|^sudo\)"
    r"|(?<!\w)(fake_)?sudo\.\s*write"
)
_FLAG_RS = re.compile(
    r"\"sudo\","
    r"|join\(\"sudo\"\)"
    r"|Some\(\"sudo\"\)"
    r"|write_stub\(\s*\"sudo\""
    r"|&\[\"sudo\"\]"
)
_SKIP_LINE = re.compile(r"^\s*(#|for\s|\(?[\"'])")
_BARE_ASSIGN = re.compile(r"^\s*[\w\.]+\s*=\s*[^=]*[\"']sudo[\"']\s*$")
_MATCH_OP = re.compile(r"==| in \(| in \[|startswith|\[0\]|\[:1\]")
_BARE_ASSIGN = re.compile(r"^\s*[\w\.]+\s*=\s*[^=]*[\"']sudo[\"']\s*$")
_FILENAME_FLAGGED = {"sudo", "sudo.py", "fake-sudo.py", "sudo-stub.py",
                     "sudo.sh", "sudo.sh.in"}
_QUOTED_CMD = re.compile("\"chown\"|'chown'|\"chmod\"|'chmod'")
_BARE_OP = re.compile(r"\bu\+rwX\b|\bconfined\(|REFUSAL_CODE|REFUSAL_MESSAGE")
_ROUTING = re.compile(r"in\s*\(\[\"chown\"\]|==\s*\[\"chown\"\]")


def _corpus(root, identity):
    """(good, bad) argv for the shared contract: decide() and the
    rendered shell must agree on every pair-shaped row. Non-pair
    argv intentionally diverges (shell execs, decide refuses) and is
    pinned separately below."""
    root, outside = str(root), str(pathlib.Path(root).parent / "outside")
    good = [
        ["-n", "chmod", "-R", "u+rwX", root],
        ["-n", "chown", "-R", identity, root],
        ["-n", "chmod", "-R", "u+rwX", root, root + "/mapdump_*_x.bin"],
    ]
    bad = [
        [], ["-n"],
        ["chmod", "-R", "u+rwX", root],
        ["chown", "-R", identity, root],
        ["-n", "chown", identity, root],
        ["-n", "chown", "--dereference", identity, root],
        ["-n", "chown", "-R", "0:0", root],
        ["-n", "chown", "-R", identity, outside],
        ["-n", "chown", "-R", identity, "relative/path"],
        ["-n", "chown", "-R", identity, root + "/../evil"],
        ["-n", "chown", "-R", identity, ""],
        ["-n", "chown", "-R", identity],
        ["-n", "chmod", "-R", "u+rwX", outside],
        ["-n", "chmod", "644", root],
        ["-n", "chmod", "-R", "644", root],
        ["-n", "chmod", "-R", "u+rwX"],
        ["-n", "chmod", "-R", "u+rwX", ""],
        ["-n", "chmod", "-R", "u+rwX", "relative/path"],
        ["-n", "chmod", "-R", "u+rwX", root + "/../evil"],
    ]
    return good, bad


class FakeSudoContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helper = runpy.run_path(str(HELPER))

    def test_pin_matches_lib_sh(self):
        text = LIB_SH.read_text(encoding="utf-8")
        self.assertEqual(
            self.helper["parse_lib_sh"](text), self.helper["RECLAIM_PIN"])

    def test_decide_contract_table(self):
        decide = self.helper["decide"]
        with tempfile.TemporaryDirectory(prefix="p11scope fake-sudo ") as tmp:
            root = pathlib.Path(tmp) / "work"
            root.mkdir()
            identity = f"{os.getuid()}:{os.getgid()}"
            uid, gid = os.getuid(), os.getgid()

            def run(argv, **kwargs):
                with contextlib.redirect_stderr(io.StringIO()):
                    return decide(argv, root=str(root), uid=uid, gid=gid,
                                  **kwargs)

            good, bad = _corpus(root, identity)
            for argv in good:
                with self.subTest(argv=argv):
                    self.assertEqual(run(argv), 0)
            self.assertEqual(
                run(["-n", "chown", "-R", identity, str(root)],
                    max_operands=1), 0)
            for argv in bad:
                with self.subTest(argv=argv):
                    self.assertEqual(run(argv), 94)
            self.assertEqual(
                run(["-n", "chown", "-R", identity, str(root), str(root)],
                    max_operands=1), 94)
            for argv in (["-n", "true"], ["true"]):
                with self.subTest(argv=argv):
                    self.assertEqual(run(argv), 94)

    def test_rendered_shell_matches_decide(self):
        helper, render = self.helper["decide"], self.helper["render_sh"]
        with tempfile.TemporaryDirectory(prefix="p11scope fake-sudo ") as tmp:
            root = pathlib.Path(tmp) / "work"
            root.mkdir()
            identity = f"{os.getuid()}:{os.getgid()}"
            uid, gid = os.getuid(), os.getgid()
            shim = pathlib.Path(tmp) / "sudo"
            shim.write_text(render(str(root), identity), encoding="utf-8")
            shim.chmod(0o755)
            good, bad = _corpus(root, identity)
            for argv in good + bad:
                with self.subTest(argv=argv):
                    with contextlib.redirect_stderr(io.StringIO()):
                        expected = helper(argv, root=str(root),
                                          uid=uid, gid=gid)
                    self.assertEqual(self._shim(shim, argv), expected)
            for argv in (["-n", "true"], ["true"], ["python3", "-c", "pass"]):
                with self.subTest(argv=argv):
                    with contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(
                            helper(argv, root=str(root), uid=uid, gid=gid), 94)
                    self.assertEqual(self._shim(shim, argv), 0)
            # Garbage-prefixed pair words fail loudly on both (the shell
            # exec-fallback cannot run them); only the code differs.
            for argv in (["X", "chmod", "-R", "u+rwX", str(root)],
                        ["-n", "X", "chown", "-R", identity, str(root)]):
                with self.subTest(argv=argv):
                    with contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(
                            helper(argv, root=str(root), uid=uid, gid=gid), 94)
                    self.assertNotEqual(self._shim(shim, argv), 0)

    @staticmethod
    def _shim(shim, argv):
        return subprocess.run(
            [str(shim), *argv], capture_output=True, text=True,
            timeout=10, env={"PATH": "/usr/bin:/bin"}).returncode

    def _walk(self):
        for base in (ROOT / "tests", ROOT / "scripts"):
            for path in sorted(base.rglob("*")):
                if not path.is_file() or "__pycache__" in path.parts:
                    continue
                if (path.suffix not in (".py", ".sh", ".in", ".rs")
                        and path.name not in _FILENAME_FLAGGED):
                    continue
                if path.resolve() in (HELPER.resolve(), SELF):
                    continue
                # A generated part is read in place, inside the file that includes it.
                if _PART_NAME.fullmatch(path.name):
                    continue
                yield path

    @staticmethod
    def _lines(path):
        if path.suffix == ".rs":
            return splitsources.join_parts(ROOT, str(path.relative_to(ROOT))).splitlines()
        return path.read_text(encoding="utf-8").splitlines()

    def test_every_sudo_fake_is_listed(self):
        for rel, digest in PINNED_FIXTURES.items():
            actual = hashlib.sha256(
                (ROOT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"{rel} changed")
        by_path = {}
        for entry in SUDO_SITES:
            by_path.setdefault(entry[0], []).append(entry)
        problems = []
        for path in self._walk():
            rel = str(path.relative_to(ROOT))
            if path.name in _FILENAME_FLAGGED:
                if rel not in PINNED_FIXTURES and rel not in by_path:
                    problems.append(f"{rel}: filename-flagged with no row")
                continue
            try:
                lines = self._lines(path)
            except (OSError, UnicodeDecodeError):
                continue
            rows = by_path.get(rel, [])
            anchored = set()
            for _p, anchor, *_ in rows:
                for i, candidate in enumerate(lines):
                    if anchor in candidate:
                        anchored.update(range(max(0, i - 12), i + 13))
            for index, line in enumerate(lines):
                flagged = _FLAG.search(line) is not None
                if path.suffix == ".rs" and _FLAG_RS.search(line):
                    flagged = True
                if not flagged or _SKIP_LINE.match(line):
                    continue
                if _BARE_ASSIGN.match(line):
                    continue
                if index not in anchored:
                    problems.append(f"{rel}:{index + 1}: unlisted sudo site: "
                                    f"{line.strip()[:100]}")
            for _p, anchor, kind, must, must_not, window in rows:
                hits = [i for i, line in enumerate(lines) if anchor in line]
                if not hits:
                    problems.append(f"{rel}: stale anchor {anchor!r}")
                    continue
                for hit in hits:
                    excerpt = "\n".join(
                        lines[max(0, hit - window):hit + window + 1])
                    for token in must:
                        if token not in excerpt:
                            problems.append(
                                f"{rel}:{hit + 1}: missing {token!r}")
                    for token in must_not:
                        if token in excerpt:
                            problems.append(
                                f"{rel}:{hit + 1}: forbidden {token!r}")
            kinds = {row[2] for row in rows}
            text = "\n".join(lines)
            if "helper" in kinds and (
                    "fake_sudo.py" not in text or "decide(" not in text):
                problems.append(f"{rel}: helper row without helper use")
            if "rendered" in kinds and (
                    "fake_sudo.py" not in text or "render_sh" not in text):
                problems.append(f"{rel}: rendered row without renderer use")
        self.assertEqual(problems, [])

    def test_no_hand_rolled_operand_matching(self):
        problems = []
        for path in self._walk():
            rel = str(path.relative_to(ROOT))
            if path.resolve() == LIB_SH.resolve():
                continue
            try:
                lines = self._lines(path)
            except (OSError, UnicodeDecodeError):
                continue
            for index, line in enumerate(lines):
                if _SKIP_LINE.match(line) or "decide(" in line:
                    continue
                if not _BARE_OP.search(line) and not (
                        _QUOTED_CMD.search(line) and _MATCH_OP.search(line)):
                    continue
                if _ROUTING.search(line):
                    following = [candidate for candidate in
                                 lines[index + 1:index + 4]
                                 if candidate.strip()]
                    if any("sys.exit(decide(" in candidate
                           for candidate in following):
                        continue
                if any(line.strip() == pin for _p, pin in OPERAND_PINS
                       if _p == rel):
                    continue
                problems.append(f"{rel}:{index + 1}: {line.strip()[:110]}")
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
