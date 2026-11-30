#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Campaign rows carry the lane of their load kind, never a free label.

Row lane was vocabulary-only and absent from the row key, so a dlopen
row labeled initial-set-provider (or a no-marker lane) passed. The
fixture specifies the binding: dlopen rows come from
late-dlopen-provider, initial_set rows from initial-set-provider.
"""
import copy
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from _loader import load_path

SCRIPT = ROOT / "scripts/check-live-discovery-evidence.py"


class RowLaneTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-live-discovery-evidence.py is missing")
        self.checker = load_path(SCRIPT)
        self.temp = tempfile.TemporaryDirectory(prefix="live-row-lane-", dir="/var/tmp")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.checker.prepare_private_root(ROOT, self.work / "private")
        self.manifest = self.checker._historical_fixture_manifest(
            self.work / "private", ROOT, {})
        self.manifest["__digest__"] = "f" * 64
        self.kernel = self.manifest["kernels"][0]

    def row(self, load_kind="dlopen", **overrides):
        row = self.checker._good_row(
            self.manifest, self.kernel, load_kind, "exported", "never", 0)
        row.update(overrides)
        return row

    def check(self, row, label="row"):
        self.checker.validate_row(row, self.manifest, label)

    def test_healthy_row_validates(self):
        """Healthy twin: a correctly labeled row passes."""
        self.check(self.row())

    def test_dlopen_row_mislabeled_initial_set_refused(self):
        """Killing test: a dlopen row cannot wear the initial-set lane."""
        with self.assertRaises(RuntimeError):
            self.check(self.row(lane="initial-set-provider"))

    def test_dlopen_row_mislabeled_no_marker_lane_refused(self):
        """Killing test: a marker row cannot wear a no-marker lane."""
        with self.assertRaises(RuntimeError):
            self.check(self.row(lane="zero-modules"))

    def test_initial_set_row_mislabeled_dlopen_lane_refused(self):
        """Symmetric twin: an initial_set row cannot wear the dlopen lane."""
        row = self.row("initial_set", lane="late-dlopen-provider")
        with self.assertRaises(RuntimeError):
            self.check(row)


if __name__ == "__main__":
    unittest.main()
