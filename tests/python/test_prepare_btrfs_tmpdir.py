#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Teardown removes only what prepare created (prepare-btrfs-tmpdir.sh).

A pre-existing empty mount point must survive teardown; only a directory
the tool created (pre-mount creation marker) and left empty may go.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "prepare-btrfs-tmpdir.sh"


class BtrfsTeardownTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "prepare-btrfs-tmpdir.sh is missing")
        self.temp = tempfile.TemporaryDirectory(prefix="btrfs-teardown-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def test_self_test_passes(self):
        proc = subprocess.run(
            [str(SCRIPT), "--self-test"], capture_output=True, text=True,
            timeout=60, env={**os.environ, "TMPDIR": str(self.work)})
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertIn("pass=6 fail=0", proc.stdout)

    def test_teardown_keeps_pre_existing_mountpoint(self):
        mnt = self.work / "mnt"
        mnt.mkdir()
        img = self.work / "img"
        img.write_bytes(b"someone else")
        proc = subprocess.run(
            [str(SCRIPT), "--teardown", str(img), str(mnt)],
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "TMPDIR": str(self.work)})
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertTrue(mnt.is_dir(), "pre-existing mount point deleted")
        self.assertFalse(img.exists(), "plain image file not removed")


if __name__ == "__main__":
    unittest.main()
