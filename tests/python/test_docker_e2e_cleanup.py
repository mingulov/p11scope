#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Docker e2e cells never delete what they did not create.

Names are proven free before anything is owned, and an image goes only
when this run created it: an early refusal (taken container name, here)
must exit without a single container or image removal, even when the
named image already exists.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
COPYUP = ROOT / "scripts" / "docker-copyup-changed-e2e.sh"
SHARED = ROOT / "scripts" / "docker-shared-layer-e2e.sh"
LATE = ROOT / "scripts" / "late-provider-negative.sh"

STUB_SUDO = """#!/bin/sh
if [ "$1" = "-n" ]; then shift; fi
exec "$@"
"""

STUB_UNAME = """#!/bin/sh
if [ "$1" = "-r" ]; then echo 6.12.111-test
elif [ "$1" = "-sr" ]; then echo "Linux 6.12.111-test"
elif [ "$1" = "-m" ]; then echo x86_64
else exec /usr/bin/uname "$@"; fi
"""

STUB_DOCKER = """#!/bin/sh
echo "docker $*" >>"$DOCKER_LOG"
if [ "$1" = "info" ]; then
    case "$*" in
        *Driver}*) echo overlay2 ;;
        *ServerVersion}*) echo 29.0.0 ;;
        *CgroupDriver}*) echo systemd ;;
        *DockerRootDir}*) echo /var/lib/docker ;;
        *) echo x ;;
    esac
    exit 0
fi
if [ "$1" = "ps" ]; then printf '%s\\n' "$TAKEN_NAMES"; exit 0; fi
if [ "$1" = "inspect" ]; then echo "sha256:preexisting"; exit 0; fi
echo "stub docker: unexpected $*" >&2
exit 1
"""


class E2eCleanupTests(unittest.TestCase):
    def setUp(self):
        for script in (COPYUP, SHARED, LATE):
            self.assertTrue(script.is_file(), f"{script} is missing")
        self.temp = tempfile.TemporaryDirectory(prefix="e2e-cleanup-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.bin = self.work / "bin"
        self.bin.mkdir()
        for name, content in (("sudo", STUB_SUDO), ("uname", STUB_UNAME),
                              ("docker", STUB_DOCKER)):
            path = self.bin / name
            path.write_text(content)
            path.chmod(0o755)
        self.docker_log = self.work / "docker.log"

    def run_refused(self, script, taken):
        env = dict(os.environ)
        env.update(PATH=str(self.bin) + os.pathsep + env.get("PATH", ""),
                   TMPDIR=str(self.work),
                   DOCKER_LOG=str(self.docker_log),
                   TAKEN_NAMES=taken)
        return subprocess.run(
            ["sh", str(script), "--host", "dev", "--observer", "/bin/true",
             "--token", "t1", "--image", "pre:existing"],
            capture_output=True, text=True, timeout=120, env=env)

    def assert_no_delete(self, proc, taken):
        self.assertEqual(proc.returncode, 3, proc.stderr[-2000:])
        self.assertIn("already exists", proc.stderr)
        calls = (self.docker_log.read_text().splitlines()
                 if self.docker_log.exists() else [])
        deletes = [call for call in calls
                   if " rm " in f" {call} " or " rmi " in f" {call} "]
        self.assertEqual(deletes, [], f"refused run deleted: {calls}")

    def test_copyup_refusal_deletes_nothing(self):
        self.assert_no_delete(
            self.run_refused(COPYUP, "d1c-b-t1"), "d1c-b-t1")

    def test_shared_refusal_deletes_nothing(self):
        self.assert_no_delete(
            self.run_refused(SHARED, "d1-a-t1\nd1-b-t1"), "d1-a-t1")

    def test_late_provider_refusal_deletes_nothing(self):
        self.assert_no_delete(
            self.run_refused(LATE, "n4-l-t1"), "n4-l-t1")


if __name__ == "__main__":
    unittest.main()
