#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The vng guest input stager: file list, proof, and every fail-closed arm.

Drives scripts/ci/guest-stage-local.sh unprivileged with a fake `mount` on
PATH (the real bind needs a guest root) and GUEST_STAGE_EXPECT_FSTYPE set
to the scratch filesystem's type. The real tmpfs bind is proven by the
run-tree vng CI legs; here the copy, byte assertions, ldd closure, proof
format and every named failure are pinned.

Run: python3 -I tests/python/test_guest_stage_local.py -v
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts/ci/guest-stage-local.sh"

FAKE_MOUNT = '''#!/bin/sh
echo "$@" >> "$FAKE_MOUNT_LOG"
case "$1" in --bind) [ -z "${FAKE_BIND_FAIL:-}" ] || exit 1;; esac
exit 0
'''
FAKE_CP_CORRUPT = '''#!/bin/sh
/bin/cp "$@" || exit 1
for last; do :; done
printf 'x' >> "$last"
'''
FAKE_LDD_MISSING = '''#!/bin/sh
echo "	libgone.so.9 => not found"
'''
FAKE_LDD_FAIL = '''#!/bin/sh
echo "ldd: boom" >&2
exit 1
'''


class GuestStageTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(HELPER.is_file(), "scripts/ci/guest-stage-local.sh is missing")
        self.assertTrue(os.access(HELPER, os.X_OK), "guest-stage-local.sh is not executable")
        self.temp = tempfile.TemporaryDirectory(prefix="guest-stage-")
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.mount_log = self.dir / "mount.log"
        self.install("mount", FAKE_MOUNT)
        self.proof = self.dir / "proof"
        self.work = self.dir / "work"
        self.data = self.dir / "data.txt"
        self.data.write_text("payload\n")
        self.script = self.dir / "tool.sh"
        self.script.write_text("#!/bin/sh\nexit 0\n")
        self.script.chmod(0o755)
        self.fstype = subprocess.run(["stat", "-f", "-c", "%T", str(self.dir)],
                                     capture_output=True, text=True).stdout.strip()

    def install(self, name, text):
        path = self.bin / name
        path.write_text(text)
        path.chmod(0o755)

    def run_helper(self, *args, env_extra=None):
        env = dict(os.environ, GUEST_STAGE_TEST="1",
                   GUEST_STAGE_EXPECT_FSTYPE=self.fstype,
                   FAKE_MOUNT_LOG=str(self.mount_log))
        env["PATH"] = str(self.bin) + os.pathsep + env["PATH"]
        if env_extra:
            env.update(env_extra)
        cmd = [str(HELPER), "--proof", str(self.proof), "--work", str(self.work), *args]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)

    def proof_lines(self):
        return self.proof.read_text().splitlines() if self.proof.exists() else []

    def assert_failed_closed(self, result, name):
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(f"ERROR {name}:", result.stderr)
        lines = self.proof_lines()
        self.assertIn(f"STAGE-FAILED {name}", lines)
        self.assertFalse([l for l in lines if l.startswith("STAGE-OK")], lines)

    def test_happy_path_stages_closure_and_writes_proof(self):
        result = self.run_helper("--bin", "/bin/sh", "--bin", str(self.script),
                                 "--bin-opt", str(self.dir / "absent"),
                                 "--file", str(self.data))
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = self.proof_lines()
        self.assertRegex(lines[-1], r"^STAGE-OK [1-9][0-9]*$")
        ok = [l.split("\t") for l in lines if l.startswith("ok\t")]
        staged = {row[1] for row in ok}
        self.assertEqual(len(ok), len(staged), "a path was staged twice")
        self.assertEqual(int(lines[-1].split()[1]), len(ok))
        for need in (os.path.realpath("/bin/sh"), str(self.script.resolve()),
                     str(self.data.resolve()), os.path.realpath("/etc/ld.so.cache")):
            self.assertIn(need, staged)
        # The loader/libc closure comes from ldd of the real binary.
        self.assertTrue([p for p in staged if "libc.so" in p], staged)
        for row in ok:
            self.assertEqual(len(row[2]), 64)
            self.assertEqual(row[3], self.fstype)
        self.assertIn("skipped\t" + str(self.dir / "absent"), lines)
        binds = [l for l in self.mount_log.read_text().splitlines() if l.startswith("--bind")]
        self.assertEqual(len(binds), len(ok))
        for row in ok:
            self.assertTrue([b for b in binds if b.endswith(" " + row[1])], row[1])

    def test_softhsm_probe_names_a_provider_or_fails_closed(self):
        result = self.run_helper("--softhsm", "--file", str(self.data))
        if result.returncode == 0:
            self.assertTrue([l for l in self.proof_lines() if "libsofthsm2.so" in l])
        else:
            self.assert_failed_closed(result, "softhsm-missing")

    def test_missing_required_binary_fails_closed(self):
        self.assert_failed_closed(self.run_helper("--bin", str(self.dir / "absent")), "bin-missing")

    def test_missing_required_file_fails_closed(self):
        self.assert_failed_closed(self.run_helper("--file", str(self.dir / "absent")), "file-missing")

    def test_unresolved_library_fails_closed(self):
        self.install("ldd", FAKE_LDD_MISSING)
        self.assert_failed_closed(self.run_helper("--bin", "/bin/sh"), "ldd-unresolved")

    def test_ldd_failure_fails_closed(self):
        self.install("ldd", FAKE_LDD_FAIL)
        self.assert_failed_closed(self.run_helper("--bin", "/bin/sh"), "ldd-failed")

    def test_corrupt_copy_fails_closed(self):
        self.install("cp", FAKE_CP_CORRUPT)
        self.assert_failed_closed(self.run_helper("--file", str(self.data)), "copy-differs")

    def test_failed_bind_fails_closed(self):
        result = self.run_helper("--file", str(self.data),
                                 env_extra={"FAKE_BIND_FAIL": "1"})
        self.assert_failed_closed(result, "bind-failed")

    def test_wrong_filesystem_after_bind_fails_closed(self):
        result = self.run_helper("--file", str(self.data),
                                 env_extra={"GUEST_STAGE_EXPECT_FSTYPE": "tmpfs-not-here"})
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertRegex(result.stderr, r"ERROR (work-fstype|not-tmpfs):")
        self.assertFalse([l for l in self.proof_lines() if l.startswith("STAGE-OK")])

    def test_non_root_without_test_seam_is_refused(self):
        if os.getuid() == 0:
            self.skipTest("running as root")
        env = dict(os.environ)
        env.pop("GUEST_STAGE_TEST", None)
        env["PATH"] = str(self.bin) + os.pathsep + env["PATH"]
        result = subprocess.run([str(HELPER), "--proof", str(self.proof), "--work",
                                 str(self.work), "--file", str(self.data)],
                                capture_output=True, text=True, timeout=60, env=env)
        self.assert_failed_closed(result, "not-root")

    def test_usage_errors(self):
        result = subprocess.run([str(HELPER), "--bogus"], capture_output=True,
                                text=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR usage", result.stderr)
        result = subprocess.run([str(HELPER), "--work", str(self.work)],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR usage", result.stderr)

    def test_run_tree_wrapper_calls_the_stager_and_checks_the_proof(self):
        text = (ROOT / "scripts/ci/run-tree-vng.sh").read_text(encoding="utf-8")
        self.assertIn("guest-stage-local.sh", text)
        self.assertIn("STAGE-OK", text)


if __name__ == "__main__":
    unittest.main()
