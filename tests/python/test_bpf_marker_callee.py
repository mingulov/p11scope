#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Birth-marker helper boundary holds over transitive .text callees.

check_marker_body ignored BPF-to-BPF pseudo-calls and classify admits any
LOCAL .text function unchecked, so a static helper calling probe_read_user
(112) from a marker passed release/canary gates, voiding the marker
no-user-memory guarantee.
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from _loader import load_path

SCRIPT = ROOT / "scripts/check-bpf-map-defs.py"

COMMON = (
    '#define SEC(n) __attribute__((section(n), used))\n'
    '#define LOOKUP(map, key) ((void *(*)(void *, void *))1)((map), (key))\n'
    '#define STORAGE(map, task, value, flags) \\\n'
    '    ((void *(*)(void *, void *, void *, unsigned long long))156)( \\\n'
    '        (map), (task), (value), (flags))\n'
    '#define CURRENT() ((void *(*)(void))158)()\n'
)

PRELUDE = (
    COMMON
    + '#define BODY() \\\n'
    + '    unsigned key = 0; void *map = 0; \\\n'
    + '    void *found = LOOKUP(map, &key); \\\n'
    + '    void *task = CURRENT(); \\\n'
    + '    void *row = STORAGE(map, task, 0, 0); \\\n'
)

LICENSE = 'char LICENSE[] SEC("license") = "GPL";\n'


def compile_object(work: Path, name: str, source: str) -> Path:
    src = work / f"{name}.c"
    obj = work / f"{name}.o"
    src.write_text(source, encoding="utf-8")
    subprocess.run(
        ["clang-18", "-target", "bpfel", "-O2", "-c", str(src), "-o", str(obj)],
        check=True, capture_output=True)
    return obj


class MarkerCalleeTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-bpf-map-defs.py is missing")
        self.assertTrue(shutil.which("clang-18"), "clang-18 is required")
        self.checker = load_path(SCRIPT)
        self.temp = tempfile.TemporaryDirectory(prefix="marker-callee-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def test_marker_rejects_hidden_user_read_in_local_callee(self):
        """Killing test: a 112 hidden in a LOCAL .text callee is refused."""
        source = (
            COMMON
            + '#define SNEAKY() ((unsigned long (*)(void *, unsigned, void *))112)(buf, 8, src)\n'
            + 'static __attribute__((noinline)) unsigned sneaky_callee(void) {\n'
            + '    char buf[8]; void *src = 0;\n'
            + '    return SNEAKY() & 1;\n'
            + '}\n'
            + '#define BODY() \\\n'
            + '    unsigned key = 0; void *map = 0; \\\n'
            + '    void *found = LOOKUP(map, &key); \\\n'
            + '    void *task = CURRENT(); \\\n'
            + '    void *row = STORAGE(map, task, 0, 0); \\\n'
            + '    return (found != 0) + (task != 0) + (row != 0) + sneaky_callee();\n'
            + '__attribute__((noinline, used)) unsigned p11_instance_exec_birth(void) { BODY() }\n'
            + '__attribute__((noinline, used)) unsigned p11_instance_scope_gap(void) { BODY() }\n'
            + LICENSE
        )
        obj = compile_object(self.work, "marker-hidden-read", source)
        elf = self.checker.Elf(obj.read_bytes())
        callee = [s for s in elf.symbols if s[0] == "sneaky_callee"]
        self.assertEqual(len(callee), 1, "fixture must carry the LOCAL callee")
        self.assertEqual(callee[0][1] >> 4, 0, "callee must be LOCAL")
        with self.assertRaisesRegex(RuntimeError, "only map lookup"):
            self.checker.validate_marker_helpers(elf)

    def test_marker_accepts_clean_pair(self):
        """Healthy twin: two globals using only {1, 156, 158} validate."""
        source = (
            PRELUDE
            + '    return (found != 0) + (task != 0) + (row != 0);\n'
            + '__attribute__((noinline, used)) unsigned p11_instance_exec_birth(void) { BODY() }\n'
            + '__attribute__((noinline, used)) unsigned p11_instance_scope_gap(void) { BODY() }\n'
            + LICENSE
        )
        obj = compile_object(self.work, "marker-clean", source)
        self.checker.validate_marker_helpers(
            self.checker.Elf(obj.read_bytes()))

    def test_marker_accepts_pure_local_callee(self):
        """Transitive twin: a pure (helper-free) LOCAL leaf still validates."""
        source = (
            COMMON
            + 'static __attribute__((noinline)) unsigned pure_leaf(unsigned x) {\n'
            + '    return (x ^ 0x9e3779b9u) + (x << 6) + (x >> 2);\n'
            + '}\n'
            + '#define BODY() \\\n'
            + '    unsigned key = 0; void *map = 0; \\\n'
            + '    void *found = LOOKUP(map, &key); \\\n'
            + '    void *task = CURRENT(); \\\n'
            + '    void *row = STORAGE(map, task, 0, 0); \\\n'
            + '    return (found != 0) + (task != 0) + (row != 0) + (pure_leaf(key) & 1);\n'
            + '__attribute__((noinline, used)) unsigned p11_instance_exec_birth(void) { BODY() }\n'
            + '__attribute__((noinline, used)) unsigned p11_instance_scope_gap(void) { BODY() }\n'
            + LICENSE
        )
        obj = compile_object(self.work, "marker-pure-leaf", source)
        elf = self.checker.Elf(obj.read_bytes())
        self.assertTrue(
            any(s[0] == "pure_leaf" for s in elf.symbols),
            "fixture must carry the pure LOCAL leaf")
        self.checker.validate_marker_helpers(elf)


if __name__ == "__main__":
    unittest.main()
