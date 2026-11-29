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
import tempfile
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

    def _mutated_table(self, mutate):
        import copy
        import json as _json

        table = _json.loads((ROOT / "scripts" / "claim-attribution.json").read_text())
        table = copy.deepcopy(table)
        mutate(table["rows"])
        tmp = Path(tempfile.mkdtemp(prefix="claim-attr-neg-"))
        data = tmp / "table.json"
        data.write_text(_json.dumps(table), encoding="utf-8")
        self.addCleanup(lambda: [p.unlink() for p in tmp.iterdir()] and tmp.rmdir())
        return data

    def test_empty_commits_rejected(self):
        def drop_commits(rows):
            rows[0]["commits"] = []

        data = self._mutated_table(drop_commits)
        proc = subprocess.run(
            [sys.executable, "-I", str(CHECKER), "--data", str(data)],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        self.assertNotEqual(proc.returncode, 0, msg=proc.stdout[-2000:])
        self.assertIn("non-empty commits array required", proc.stdout)

    def test_empty_symbols_rejected(self):
        def drop_symbols(rows):
            rows[0]["commits"][0]["symbols"] = []

        data = self._mutated_table(drop_symbols)
        proc = subprocess.run(
            [sys.executable, "-I", str(CHECKER), "--data", str(data)],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        self.assertNotEqual(proc.returncode, 0, msg=proc.stdout[-2000:])
        self.assertIn("non-empty symbols array", proc.stdout)


if __name__ == "__main__":
    unittest.main()
