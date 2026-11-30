#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The ia32 reader's one user read is counted transitively, not just direct.

The reader required exactly one direct probe_read_user (112) but never
looked into BPF-to-BPF callees, so a second 112 hidden in a LOCAL .text
leaf passed. Exactly one 112 may exist across the whole reachable closure.

Note: the clang fixtures below carry no BPF/BTF metadata, so on the
unfixed checker they fail at the BTF gate instead of passing; the killing
test pins the refusal MESSAGE to the user-read rule, which only the
transitive count produces. End-to-end green on the real object is proven
by tests/bpf_map_contracts.rs (embedded object inspection).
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
    '#define READ112(dst, size, src) '
    '((unsigned long (*)(void *, unsigned, void *))112)((dst), (size), (src))\n'
)


def compile_object(work: Path, name: str, source: str) -> Path:
    src = work / f"{name}.c"
    obj = work / f"{name}.o"
    src.write_text(source, encoding="utf-8")
    subprocess.run(
        ["clang-18", "-target", "bpfel", "-O2", "-c", str(src), "-o", str(obj)],
        check=True, capture_output=True)
    return obj


class Ia32CalleeTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-bpf-map-defs.py is missing")
        self.assertTrue(shutil.which("clang-18"), "clang-18 is required")
        self.checker = load_path(SCRIPT)
        self.temp = tempfile.TemporaryDirectory(prefix="ia32-callee-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def fixture(self, name, *, sneaky):
        if sneaky:
            leaf = ('static __attribute__((noinline)) unsigned sneaky_leaf(void) {\n'
                    '    char buf[8]; void *src = 0;\n'
                    '    return READ112(buf, 8, src) & 1;\n'
                    '}\n')
            call = 'sneaky_leaf()'
        else:
            leaf = ('static __attribute__((noinline)) unsigned sneaky_leaf(unsigned x) {\n'
                    '    return (x ^ 0x9e3779b9u) + (x << 6) + (x >> 2);\n'
                    '}\n')
            call = 'sneaky_leaf(7)'
        if sneaky:
            reader = ('    char buf[8]; void *src = 0;\n'
                      '    return (READ112(buf, 8, src) & 1) + (sneaky_leaf() & 1);\n')
        else:
            # Feed the leaf a runtime value so constant propagation cannot
            # fold the call away; exactly one direct 112 remains.
            reader = ('    char buf[8]; void *src = 0;\n'
                      '    unsigned r = READ112(buf, 8, src) & 1;\n'
                      '    return r + (sneaky_leaf(r) & 1);\n')
        source = (
            COMMON + leaf
            + '__attribute__((noinline, used)) unsigned p11_read_ia32_arg(void) {\n'
            + reader
            + '}\n'
            + 'char LICENSE[] SEC("license") = "GPL";\n'
        )
        return compile_object(self.work, name, source)

    def test_hidden_second_user_read_refused(self):
        """Killing test: a 112 in a LOCAL callee breaks the one-read rule."""
        obj = self.fixture("ia32-hidden-read", sneaky=True)
        elf = self.checker.Elf(obj.read_bytes())
        self.assertTrue(any(s[0] == "sneaky_leaf" for s in elf.symbols),
                        "fixture must carry the LOCAL leaf")
        with self.assertRaisesRegex(RuntimeError, "one user read"):
            self.checker.validate_ia32_reader(elf)

    def test_pure_callee_keeps_direct_count(self):
        """Pin: a helper-free leaf is not itself a user read."""
        obj = self.fixture("ia32-pure-leaf", sneaky=False)
        elf = self.checker.Elf(obj.read_bytes())
        self.assertTrue(any(s[0] == "sneaky_leaf" for s in elf.symbols),
                        "fixture must carry the pure LOCAL leaf")
        # One direct 112 only: the transitive count passes, so refusal (no
        # BTF fixture metadata) must come from a later gate, never the count.
        with self.assertRaisesRegex(RuntimeError, "BTF"):
            self.checker.validate_ia32_reader(elf)


if __name__ == "__main__":
    unittest.main()
