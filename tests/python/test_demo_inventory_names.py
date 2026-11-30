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

    def test_production_tail_is_the_bare_verify_call(self):
        # The self-test proves verify_inventory_names refuses unjoined
        # names; this pins the production tail itself: the demo must
        # end with exactly one bare verify call (its exit status is
        # the demo's verdict), exactly one definition, and valid
        # syntax — so the call cannot be dropped, duplicated,
        # wrapped, or edited without failing here. (The full demo
        # runs only in the privileged lane; see ci.yml.)
        text = SCRIPT.read_text()
        lines = text.splitlines()
        calls = [line for line in lines if line == "verify_inventory_names"]
        self.assertEqual(len(calls), 1, calls)
        defs = [line for line in lines
                if line == "verify_inventory_names() {"]
        self.assertEqual(len(defs), 1, defs)
        substantive = [line for line in lines
                       if line.strip()
                       and not line.lstrip().startswith("#")]
        self.assertEqual(substantive[-1], "verify_inventory_names")
        proc = subprocess.run(
            ["sh", "-n", str(SCRIPT)],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
