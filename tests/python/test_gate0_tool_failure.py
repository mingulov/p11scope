#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Gate-0 refuses when section bytes cannot be dumped, never skips.

section_bytes returned None both for absent sections and for objcopy
failures, so a both-sides dump failure silently skipped the section and
the pair could pass as identical. A section readelf lists must dump or
raise (NOBITS has no bytes by design and stays header-covered).
"""
import os
import re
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

SCRIPT = ROOT / "scripts/check-gate0-identity.py"


class ToolFailureTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-gate0-identity.py is missing")
        self.checker = load_path(SCRIPT)
        self.temp = tempfile.TemporaryDirectory(prefix="gate0-tool-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        source = self.work / "t.c"
        source.write_text("int big[1024]; extern int ext(int); int use(void){return ext(41) + big[0];}\n")
        self.dirs = []
        for name in ("w1", "w2"):
            directory = self.work / name
            directory.mkdir()
            subprocess.run(["gcc", "-c", str(source), "-o", str(directory / "t.o")],
                           check=True, capture_output=True)
            self.dirs.append(directory)
        self.base = self.dirs[0] / "t.o"
        self.cand = self.dirs[1] / "t.o"

    def flip_reloc_byte(self):
        out = subprocess.run(["readelf", "-S", "-W", str(self.cand)],
                             capture_output=True, text=True, check=True).stdout
        match = re.search(r"\[\s*\d+\]\s+(\.rela?\.\w+)\s+\S+\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)", out)
        self.assertIsNotNone(match, "fixture needs a relocation section")
        offset = int(match.group(2), 16)
        body = bytearray(self.cand.read_bytes())
        body[offset + 8] ^= 0xFF
        self.cand.write_bytes(body)

    def test_reloc_difference_reported(self):
        """Control twin: differing reloc bytes are reported when readable."""
        self.flip_reloc_byte()
        problems = self.checker.compare_object(self.base, self.cand)
        self.assertTrue(any("differs" in problem for problem in problems), problems)

    def test_dump_failure_raises(self):
        """Killing test: an undumpable listed section raises, never skips."""
        self.flip_reloc_byte()
        for directory in self.dirs:
            os.chmod(directory, 0o555)
        try:
            with self.assertRaises(RuntimeError):
                self.checker.compare_object(self.base, self.cand)
        finally:
            for directory in self.dirs:
                os.chmod(directory, 0o755)

    def test_nobits_without_bytes_still_passes(self):
        """NOBITS twin: identical objects with .bss compare clean."""
        out = subprocess.run(["readelf", "-S", "-W", str(self.base)],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn(".bss", out, "fixture needs a NOBITS section")
        self.assertEqual(self.checker.compare_object(self.base, self.cand), [])


if __name__ == "__main__":
    unittest.main()
