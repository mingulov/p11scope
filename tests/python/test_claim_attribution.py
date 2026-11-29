#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Suite driver for the v0.7.2 claim-attribution checker (RUN).

Runs scripts/check-claim-attribution.py against the v0.7.1..HEAD release
line and fails when any cited commit is out of range, unresolvable by
patch-id, or missing a named symbol in its own diff.
"""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "check-claim-attribution.py"


class ClaimAttribution(unittest.TestCase):
    def test_table_passes(self):
        proc = subprocess.run(
            [sys.executable, "-I", str(CHECKER)],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=(proc.stdout[-4000:] + "\n" + proc.stderr[-1000:]),
        )


if __name__ == "__main__":
    unittest.main()
