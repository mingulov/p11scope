#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Demo driver loops stop with the signer children they started.

Cleanup kills each loop's direct children before the loop itself, so no
mid-sign child is orphaned onto init.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "demo.sh"


class DemoCleanupTests(unittest.TestCase):
    def test_self_test_passes(self):
        with tempfile.TemporaryDirectory(prefix="demo-cleanup-") as work:
            proc = subprocess.run(
                ["sh", str(SCRIPT), "--self-test"],
                capture_output=True, text=True, timeout=60,
                env={**os.environ, "TMPDIR": work})
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            self.assertIn("demo self-test: OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
