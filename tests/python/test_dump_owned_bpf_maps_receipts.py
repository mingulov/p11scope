#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Binary receipts take ownership on the open fd, never by path after close.

`write_binary_receipt` runs as root in a caller-writable directory. A
`chown(path)` after close lets a rename+symlink swap redirect ownership
to a victim file; the fix mirrors `write_receipt`: fchown the open fd
before any byte is written, with symlink refusal and O_NOFOLLOW.
"""
import importlib.util
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
DUMPER = ROOT / "scripts" / "dump-owned-bpf-maps.py"

NEEDS_ROOT = os.getuid() == 0


def load_dumper():
    spec = importlib.util.spec_from_file_location(
        "dump_owned_bpf_maps_receipts", str(DUMPER))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BinaryReceiptTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(DUMPER.is_file(), "dump-owned-bpf-maps.py is missing")
        self.dumper = load_dumper()
        self.temp = tempfile.TemporaryDirectory(prefix="bin-receipt-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def test_preplanted_symlink_is_refused_loudly(self):
        victim = self.work / "victim.bin"
        victim.write_bytes(b"victim")
        link = self.work / "mapdump_x.bin"
        link.symlink_to(victim)
        with self.assertRaises(RuntimeError) as raised:
            self.dumper.write_binary_receipt(link, b"receipt")
        self.assertIn("symlink", str(raised.exception))
        self.assertTrue(link.is_symlink(), "refusal must not consume the link")
        self.assertEqual(victim.read_bytes(), b"victim")

    @unittest.skipUnless(NEEDS_ROOT, "receipt ownership needs root")
    def test_swap_in_chown_window_never_takes_the_victim(self):
        victim = self.work / "victim.bin"
        victim.write_bytes(b"victim")
        path = self.work / "mapdump_x.bin"
        real_chown = os.chown

        def swap_then_chown(target, uid, gid, **kw):
            # The attacker's swap lands exactly in the close..chown
            # window: rename the receipt away, symlink the path at the
            # victim, then let the real chown run.
            os.rename(target, self.work / "stashed.bin")
            os.symlink(victim, target)
            return real_chown(target, uid, gid, **kw)

        env = {"SUDO_UID": "65534", "SUDO_GID": "65534"}
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch.object(os, "chown",
                                   side_effect=swap_then_chown) as chown:
                self.dumper.write_binary_receipt(path, b"receipt-bytes")
        self.assertEqual(os.lstat(victim).st_uid, 0,
                         "victim ownership changed through the swap window")
        self.assertEqual(chown.call_count, 0,
                         "ownership must ride the fd, never chown(path)")
        self.assertEqual(path.read_bytes(), b"receipt-bytes")
        self.assertEqual(os.lstat(path).st_uid, 65534)
        self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o600)

    @unittest.skipUnless(NEEDS_ROOT, "receipt ownership needs root")
    def test_existing_receipt_is_never_overwritten(self):
        path = self.work / "mapdump_x.bin"
        path.write_bytes(b"first")
        env = {"SUDO_UID": "65534", "SUDO_GID": "65534"}
        with mock.patch.dict(os.environ, env, clear=False):
            with self.assertRaises(FileExistsError):
                self.dumper.write_binary_receipt(path, b"second")
        self.assertEqual(path.read_bytes(), b"first")


if __name__ == "__main__":
    unittest.main()
