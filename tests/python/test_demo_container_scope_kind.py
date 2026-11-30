#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The kind demo never deletes a cluster it did not create.

Cleanup arms only after `kind create` succeeds: when creation fails
(possibly because a foreign cluster took the name since the pre-check),
the EXIT trap must not delete anything.
"""
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "demo" / "container-scope-kind.sh"

STUB_SUDO = """#!/bin/sh
if [ "$1" = "-n" ]; then shift; fi
exec "$@"
"""

STUB_DOCKER = """#!/bin/sh
if [ "$1" = "info" ]; then exit 0; fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
    if [ "$3" = "--format" ]; then echo 1; exit 0; fi
    exit 0
fi
echo "stub docker: unexpected $*" >&2
exit 1
"""

STUB_KIND = """#!/bin/sh
echo "kind $*" >>"$KIND_LOG"
if [ "$1" = "get" ]; then exit 0; fi
if [ "$1" = "create" ]; then echo "kind: cluster exists" >&2; exit 1; fi
exit 0
"""

STUB_KUBECTL = """#!/bin/sh
exit 0
"""

STUB_OBSERVER = """#!/bin/sh
exit 0
"""


class KindCleanupTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "container-scope-kind.sh is missing")
        self.temp = tempfile.TemporaryDirectory(prefix="kind-cleanup-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.bin = self.work / "bin"
        self.bin.mkdir()
        for name, content in (("sudo", STUB_SUDO), ("docker", STUB_DOCKER),
                              ("kind", STUB_KIND), ("kubectl", STUB_KUBECTL),
                              ("observer", STUB_OBSERVER)):
            path = self.bin / name
            path.write_text(content)
            path.chmod(0o755)
        self.kind_log = self.work / "kind.log"

    def run_demo(self):
        env = dict(os.environ)
        env.update(PATH=str(self.bin) + os.pathsep + env.get("PATH", ""),
                   TMPDIR=str(self.work), KIND_LOG=str(self.kind_log))
        return subprocess.run(
            ["sh", str(SCRIPT), "--observer", str(self.bin / "observer")],
            capture_output=True, text=True, timeout=120, env=env)

    def test_failed_create_deletes_nothing(self):
        proc = self.run_demo()
        self.assertEqual(proc.returncode, 1, proc.stderr[-2000:])
        self.assertIn("kind create failed", proc.stderr)
        calls = self.kind_log.read_text().splitlines() if self.kind_log.exists() else []
        self.assertTrue(any(call.startswith("kind create ") for call in calls), calls)
        self.assertFalse(
            any(call.startswith("kind delete ") for call in calls),
            f"foreign cluster deleted: {calls}")


if __name__ == "__main__":
    unittest.main()
