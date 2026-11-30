#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Frozen campaign parameters bind by equality, never by shape.

bind_manifest claims "nothing here trusts the manifest text" but checks
kernels/caps/deadlines/topology by shape only, while load_manifest
recomputes the digest over whatever bytes it reads. Edited budgets and
kernels therefore pass the bind and the preflight.
"""
import copy
import json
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


class FrozenManifestTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-live-discovery-evidence.py is missing")
        self.checker = load_path(SCRIPT)
        self.temp = tempfile.TemporaryDirectory(prefix="live-frozen-", dir="/var/tmp")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        # The historical manifest path is what the checker's own self-test
        # uses for bind_manifest mutation coverage (no prepared inputs).
        self.paths = self.checker.prepare_private_root(ROOT, self.work / "private")
        self.manifest = self.checker._historical_fixture_manifest(
            self.work / "private", ROOT, {})

    def bind(self, manifest):
        self.checker.bind_manifest(manifest, ROOT)

    def test_baseline_binds(self):
        """Healthy twin: the frozen manifest binds."""
        self.bind(copy.deepcopy(self.manifest))

    def test_edited_caps_refused(self):
        """Killing test: a substituted capability set is refused."""
        bad = copy.deepcopy(self.manifest)
        bad["caps"] = ["CAP_SYS_ADMIN"]
        with self.assertRaises(RuntimeError):
            self.bind(bad)

    def test_edited_deadlines_refused(self):
        """Killing test: edited deadlines are refused."""
        bad = copy.deepcopy(self.manifest)
        bad["deadlines"] = {"attempt_seconds": 999999, "campaign_seconds": 1,
                            "pause_poll_ms": 0}
        with self.assertRaises(RuntimeError):
            self.bind(bad)

    def test_edited_kernels_refused(self):
        """Killing test: substituted kernels are refused."""
        bad = copy.deepcopy(self.manifest)
        bad["kernels"][0]["name"] = "evil"
        bad["kernels"][0]["release_prefix"] = "9.9."
        with self.assertRaises(RuntimeError):
            self.bind(bad)

    def test_edited_topology_refused(self):
        """Killing test: edited topology is refused."""
        bad = copy.deepcopy(self.manifest)
        bad["topology"] = {"cold_boot": False, "containers": []}
        with self.assertRaises(RuntimeError):
            self.bind(bad)

    def test_reloaded_edit_still_refused(self):
        """Digest self-reference: a re-saved edit binds to no one."""
        bad = copy.deepcopy(self.manifest)
        bad["caps"] = ["CAP_SYS_ADMIN"]
        path = self.work / "manifest.json"
        path.write_text(json.dumps(bad, indent=2, sort_keys=True) + "\n")
        with self.assertRaises(RuntimeError):
            self.bind(self.checker.load_manifest(path))


if __name__ == "__main__":
    unittest.main()
