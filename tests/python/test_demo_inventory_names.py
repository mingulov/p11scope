#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Demo caller names join SoftHSM by typed edge rows, never bare text.

The demo PASS requires each expected caller executable to join the
SoftHSM module by an edge row in inventory.json: a name appearing
anywhere else in the concise text (diagnostics, gaps, other modules)
must not satisfy it.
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


class DemoInventoryNamesTests(unittest.TestCase):
    def test_self_test_passes(self):
        with tempfile.TemporaryDirectory(prefix="demo-names-") as work:
            proc = subprocess.run(
                ["sh", str(SCRIPT), "--self-test"],
                capture_output=True, text=True, timeout=120,
                env={**os.environ, "TMPDIR": work})
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            self.assertIn("demo self-test: OK", proc.stdout)

    def test_production_flow_calls_the_names_check(self):
        # The self-test proves the check function refuses unjoined
        # names; this pins the production call site itself, so the
        # demo cannot silently stop calling it. (The full demo runs
        # only in the privileged lane; see ci.yml.)
        text = SCRIPT.read_text()
        self.assertIn('check_inventory_names "$OUT/inventory.json"',
                      text)


if __name__ == "__main__":
    unittest.main()
