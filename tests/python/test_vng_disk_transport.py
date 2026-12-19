#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""vng_disk_syncback: bounded, logged retry of the readback mount.

Sources scripts/ci/vng-disk-transport.sh with stub sudo/qemu-nbd/mount/
umount on PATH (no root, no nbd, no vng). The stub mount fails a chosen
number of times, or forever, and counts its calls.

Run: python3 -I tests/python/test_vng_disk_transport.py -v
"""

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/vng-disk-transport.sh"

STUBS = {
    "sudo": 'shift; exec "$@"\n',
    "modprobe": "exit 0\n",
    "qemu-nbd": 'echo "$@" >> "$STUB_DIR/nbd.log"; exit 0\n',
    "umount": 'rm -f "$1/result.txt"\n',
    "mount": (
        'n=$(cat "$STUB_DIR/mount.count" 2>/dev/null || echo 0); n=$((n+1))\n'
        'echo $n > "$STUB_DIR/mount.count"\n'
        'if [ "$n" -le "$MOUNT_FAILS" ]; then echo "mount: wrong fs type" >&2; exit 32; fi\n'
        'for last; do :; done\n'
        'echo data > "$last/result.txt"\n'
    ),
}


class SyncbackRetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vng-disk-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(self.tmp)]))
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name, body in STUBS.items():
            path = self.bin / name
            path.write_text("#!/bin/sh\n" + body)
            path.chmod(0o755)
        self.out = self.tmp / "out"
        self.out.mkdir()

    def run_syncback(self, fails, tries=4, delay="0.01"):
        env = {
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "STUB_DIR": str(self.tmp),
            "MOUNT_FAILS": str(fails),
            "VNG_DISK_MOUNT_TRIES": str(tries),
            "VNG_DISK_MOUNT_DELAY": delay,
        }
        result = subprocess.run(
            ["sh", "-c", f'. "{SCRIPT}"; vng_disk_syncback img.qcow2 "{self.out}" result.txt'],
            env=env, capture_output=True, text=True, timeout=30)
        count_file = self.tmp / "mount.count"
        calls = int(count_file.read_text()) if count_file.exists() else 0
        return result, calls

    def test_first_try_success_logs_no_retry(self):
        result, calls = self.run_syncback(0)
        self.assertEqual((result.returncode, calls), (0, 1), result.stderr)
        self.assertNotIn("retrying", result.stderr)
        self.assertEqual((self.out / "result.txt").read_text(), "data\n")

    def test_slow_device_mounts_after_logged_retries(self):
        result, calls = self.run_syncback(2)
        self.assertEqual((result.returncode, calls), (0, 3), result.stderr)
        self.assertEqual(result.stderr.count("readback mount not ready"), 2)
        self.assertIn("attempt 2 of 4", result.stderr)
        self.assertEqual((self.out / "result.txt").read_text(), "data\n")
        self.assertIn("-d", (self.tmp / "nbd.log").read_text())

    def test_retries_wait_the_configured_delay(self):
        started = time.monotonic()
        result, calls = self.run_syncback(2, delay="0.3")
        self.assertEqual((result.returncode, calls), (0, 3), result.stderr)
        self.assertGreaterEqual(time.monotonic() - started, 0.55)

    def test_last_allowed_attempt_still_succeeds(self):
        result, calls = self.run_syncback(3, tries=4)
        self.assertEqual((result.returncode, calls), (0, 4), result.stderr)

    def test_never_appearing_device_fails_typed_after_bound(self):
        result, calls = self.run_syncback(10**6, tries=4)
        self.assertEqual((result.returncode, calls), (1, 4), result.stderr)
        self.assertEqual(result.stderr.count("readback mount not ready"), 3)
        self.assertIn("readback mount failed: img.qcow2 (attempt 4 of 4", result.stderr)
        self.assertIn("wrong fs type", result.stderr)
        self.assertFalse((self.out / "result.txt").exists())
        self.assertFalse((self.out / ".vng-syncmnt").exists())
        self.assertIn("-d", (self.tmp / "nbd.log").read_text())


if __name__ == "__main__":
    unittest.main()
