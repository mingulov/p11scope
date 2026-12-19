#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""vng disk transport: single-attempt readback mount and clean guest exit.

Sources scripts/ci/vng-disk-transport.sh with stub sudo/qemu-nbd/mount/
umount on PATH (no root, no nbd, no vng). The stub mount fails a chosen
number of times, or forever, and counts its calls.

Run: python3 -I tests/python/test_vng_disk_transport.py -v
"""

import os
import re
import subprocess
import sys
import tempfile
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


class SyncbackTests(unittest.TestCase):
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

    def run_syncback(self, fails):
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "STUB_DIR": str(self.tmp),
               "MOUNT_FAILS": str(fails)}
        result = subprocess.run(
            ["sh", "-c", f'. "{SCRIPT}"; vng_disk_syncback img.qcow2 "{self.out}" result.txt'],
            env=env, capture_output=True, text=True, timeout=30)
        count_file = self.tmp / "mount.count"
        calls = int(count_file.read_text()) if count_file.exists() else 0
        return result, calls

    def test_healthy_mount_reads_back_once(self):
        result, calls = self.run_syncback(0)
        self.assertEqual((result.returncode, calls), (0, 1), result.stderr)
        self.assertEqual((self.out / "result.txt").read_text(), "data\n")

    def test_mount_error_is_typed_on_the_first_attempt_without_retry(self):
        result, calls = self.run_syncback(1)
        self.assertEqual((result.returncode, calls), (1, 1), result.stderr)
        self.assertIn("readback mount failed: img.qcow2 (/dev/nbd0: mount: wrong fs type)", result.stderr)
        self.assertNotIn("retrying", result.stderr)
        self.assertFalse((self.out / "result.txt").exists())
        self.assertFalse((self.out / ".vng-syncmnt").exists())
        self.assertIn("-d", (self.tmp / "nbd.log").read_text())


class GuestLeaveTests(unittest.TestCase):
    """Class: every guest writer must leave the results disk clean."""

    def leave(self, umount_body):
        tmp = Path(tempfile.mkdtemp(prefix="vng-leave-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(tmp)]))
        for name, body in (("sync", "echo sync >> $LOG\n"), ("umount", umount_body)):
            (tmp / name).write_text("#!/bin/sh\n" + body)
            (tmp / name).chmod(0o755)
        env = {"PATH": f"{tmp}:{os.environ['PATH']}", "LOG": str(tmp / "log")}
        result = subprocess.run(
            ["sh", "-c", f'. "{SCRIPT}"; eval "$VNG_DISK_GUEST_LEAVE"; echo after'],
            env=env, capture_output=True, text=True, timeout=30)
        log = (tmp / "log").read_text() if (tmp / "log").exists() else ""
        return result, log

    def test_leave_syncs_then_unmounts(self):
        result, log = self.leave('echo "umount $*" >> $LOG\n')
        self.assertEqual((result.returncode, result.stdout), (0, "after\n"), result.stderr)
        self.assertEqual(log, "sync\numount /mnt\n")

    def test_failed_unmount_exits_2_with_typed_marker(self):
        result, _ = self.leave("exit 1\n")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "INNER-UMOUNT-FAIL\n")

    def test_every_guest_writer_carries_the_leave(self):
        # Sweep: every script that mounts the disk in the guest.
        users = sorted(p.name for p in (ROOT / "scripts").glob("*.sh")
                       if "VNG_DISK_GUEST_ENTER" in p.read_text() or "--disk" in p.read_text())
        self.assertEqual(users, ["check-bpf-load-kernels.sh", "qualify-public-cli-vng.sh"])
        bpf = (ROOT / "scripts/check-bpf-load-kernels.sh").read_text()
        execs = re.findall(r'^\s*(EXEC\w*)="\$GUEST_ENTER && .*"$', bpf, re.M)
        self.assertEqual(sorted(execs), ["EXEC1", "EXEC2", "EXEC_C", "EXEC_W"])
        for line in bpf.splitlines():
            if re.match(r'\s*EXEC\w*="\$GUEST_ENTER', line):
                self.assertTrue(line.endswith('$GUEST_LEAVE"'), line[:40])
        self.assertIn('GUEST_LEAVE="; $VNG_DISK_GUEST_LEAVE"', bpf)
        self.assertEqual(len(re.findall(r"^\s*GUEST_LEAVE=$", bpf, re.M)), 1)
        cli = (ROOT / "scripts/qualify-public-cli-vng.sh").read_text()
        inner = cli.split("inner-disk.sh", 1)[1].split("\nINNER\n", 1)[0]
        self.assertTrue(inner.rstrip().endswith("echo INNER-DONE") and "\n$VNG_DISK_GUEST_LEAVE\n" in inner)


if __name__ == "__main__":
    unittest.main()
