#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""A prearm-only module counts as uncorroborated, like manifest-only.

The oracle admitted sources==["prearm"] as uncorroborated but its standalone
count covered only "manifest" sources, so valid producer-faithful evidence
(producer=1, per docs/usage.md) failed with "want 0, got 1".
"""
import copy
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from _loader import load_path

SCRIPT = ROOT / "scripts/check-capture-evidence.py"


class PrearmOracleTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-capture-evidence.py is missing")
        self.oracle = load_path(SCRIPT)

    def check(self, sources, uncorroborated):
        evidence = {
            "discovery": copy.deepcopy(self.oracle.discovery_fixture(tuple(sources))),
            "surfaces": [],
            "manifest_object_fallbacks": [],
            "discovery_conflicts": 0,
            "discovery_uncorroborated": uncorroborated,
            "completeness": "COMPLETE",
        }
        self.oracle.exact_manifest_object_fallbacks(evidence)

    def test_prearm_only_counts_as_uncorroborated(self):
        """Killing test: producer-faithful prearm-only evidence validates."""
        try:
            self.check(["prearm"], 1)
        except AssertionError as error:
            self.fail(f"valid prearm-only evidence rejected (false red): {error}")

    def test_prearm_only_rejects_zero(self):
        """The fixed count is exact: a prearm-only module with 0 fails."""
        with self.assertRaises(AssertionError):
            self.check(["prearm"], 0)

    def test_manifest_only_still_counts(self):
        """Whole-class twin: manifest-only still counts exactly one."""
        self.check(["manifest"], 1)
        with self.assertRaises(AssertionError):
            self.check(["manifest"], 0)

    def test_manifest_prearm_counts_once(self):
        """Whole-class twin: manifest+prearm without scan counts once."""
        self.check(["manifest", "prearm"], 1)
        with self.assertRaises(AssertionError):
            self.check(["manifest", "prearm"], 0)

    def test_scan_only_counts_zero(self):
        """Whole-class twin: a scan-only module is not standalone."""
        self.check(["scan"], 0)
        with self.assertRaises(AssertionError):
            self.check(["scan"], 1)

    def test_scan_manifest_corroborated_counts_zero(self):
        """Corroborated modules never count, even with manifest/prearm."""
        self.check(["scan", "manifest"], 0)
        with self.assertRaises(AssertionError):
            self.check(["scan", "manifest"], 1)
        self.check(["scan", "prearm"], 0)
        with self.assertRaises(AssertionError):
            self.check(["scan", "prearm"], 1)


if __name__ == "__main__":
    unittest.main()
