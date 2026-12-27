#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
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
    "blockdev": "echo 1048576\n",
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

    def stub_blockdev(self, body):
        (self.bin / "blockdev").write_text("#!/bin/sh\n" + body)
        (self.bin / "sleep").write_text("#!/bin/sh\nexit 0\n")
        (self.bin / "sleep").chmod(0o755)

    def test_a_late_device_size_is_waited_for(self):
        # `qemu-nbd -c` returns before the kernel has set the size.
        self.stub_blockdev('echo x >> "$STUB_DIR/size.log"\n'
                           '[ "$(wc -l < "$STUB_DIR/size.log")" -ge 4 ] && echo 1048576 || echo 0\n')
        result, calls = self.run_syncback(0)
        self.assertEqual((result.returncode, calls), (0, 1), result.stderr)
        self.assertEqual((self.tmp / "size.log").read_text().count("x"), 4)

    def test_a_device_without_a_size_is_detached_and_named(self):
        self.stub_blockdev("echo 0\n")
        result, calls = self.run_syncback(0)
        self.assertEqual((result.returncode, calls), (1, 0), result.stderr)
        self.assertIn("/dev/nbd0 reports no size", result.stderr)
        self.assertIn("-d /dev/nbd0", (self.tmp / "nbd.log").read_text())


def sh_quote(text):
    return "'" + text.replace("'", "'\\''") + "'"


class MkfsDiagnosticTests(unittest.TestCase):
    def test_mkfs_failure_keeps_the_tool_error_text(self):
        tmp = Path(tempfile.mkdtemp(prefix="vng-mkfs-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(tmp)]))
        for name, body in (("sudo", 'shift; exec "$@"\n'), ("modprobe", "exit 0\n"),
                           ("qemu-img", "exit 0\n"), ("qemu-nbd", "exit 0\n"),
                           ("blockdev", "echo 1048576\n"),
                           ("mkfs.ext4", 'echo "mke2fs: device too small" >&2; exit 1\n')):
            (tmp / name).write_text("#!/bin/sh\n" + body)
            (tmp / name).chmod(0o755)
        result = subprocess.run(
            ["sh", "-c", f'. "{SCRIPT}"; vng_disk_create "{tmp}/img.qcow2" 8'],
            env={"PATH": f"{tmp}:{os.environ['PATH']}"}, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertIn("disk mkfs failed:", result.stderr)
        self.assertIn("(/dev/nbd0: mke2fs: device too small)", result.stderr)


class GuestLeaveTests(unittest.TestCase):
    """Class: every guest writer must leave the results disk clean.

    Every check runs or expands the real text: the transport helper, the
    four bpf-kernels EXEC templates (extracted from the driver source and
    evaluated by bash) and the public-CLI inner script heredoc."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vng-leave-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(self.tmp)]))
        self.mnt = (self.tmp / "mnt")
        self.mnt.mkdir()
        self.mnt = self.mnt.resolve()
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.log = self.tmp / "log"
        stubs = {
            "modprobe": "exit 0\n",
            "mount": f'echo "mount $*" >> "{self.log}"\n',
            "sync": f'echo sync >> "{self.log}"\n',
            # Like the kernel: a mount point is busy while any process
            # (here the guest shell) has its cwd inside it.
            "umount": (f'case "$(pwd -P)/" in "$1"/*) echo "umount: $1: target is busy" >&2; exit 32;; esac\n'
                       f'echo "umount $1" >> "{self.log}"\n'
                       + ("[ -z \"$STUB_UMOUNT_FAIL\" ] || exit 1\n")),
            "observer": ('echo "doctor ok"; echo \'{"record":"x"}\' >&9; exit 0\n'),
        }
        for name, body in stubs.items():
            (self.bin / name).write_text("#!/bin/sh\n" + body)
            (self.bin / name).chmod(0o755)

    def env(self, **extra):
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}"}
        env.update(extra)
        return env

    def at_scratch_mnt(self, text):
        return text.replace("/mnt", str(self.mnt))

    def run_guest(self, command, **extra):
        return subprocess.run(["sh", "-c", self.at_scratch_mnt(command)], cwd="/",
                              env=self.env(**extra), capture_output=True, text=True, timeout=60)

    def bash_expand(self, program):
        result = subprocess.run(["bash", "-c", program], env=self.env(), capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def helper_values(self):
        out = self.bash_expand(f'. "{SCRIPT}"; printf "%s\\0%s" "$VNG_DISK_GUEST_ENTER" "$VNG_DISK_GUEST_LEAVE"')
        enter, leave = out.split("\0")
        return enter, leave

    # (a) the real enter + leave sequence, cwd inside the mount point
    def test_real_enter_then_leave_syncs_and_unmounts_from_outside_the_mount(self):
        enter, leave = self.helper_values()
        result = self.run_guest(f"{enter}; echo payload > out.txt; {leave}; echo after")
        self.assertEqual((result.returncode, result.stdout), (0, "after\n"), result.stderr)
        self.assertEqual((self.mnt / "out.txt").read_text(), "payload\n")
        lines = self.log.read_text().splitlines()
        self.assertEqual(lines[-2:], ["sync", f"umount {self.mnt}"])

    def test_failed_unmount_exits_2_with_typed_marker(self):
        enter, leave = self.helper_values()
        result = self.run_guest(f"{enter}; {leave}; echo after", STUB_UMOUNT_FAIL="1")
        self.assertEqual((result.returncode, result.stdout), (2, "INNER-UMOUNT-FAIL\n"), result.stderr)

    # (b) the four bpf-kernels guest commands, expanded from the driver source
    def bpf_execs(self, outdir, observer, probe, kernel, leave_line=True):
        src = (ROOT / "scripts/check-bpf-load-kernels.sh").read_text()
        shared = (ROOT / "scripts/bpf-guest-env.sh").read_text()
        q = re.search(r"^q\(\) \{\n.*?^\}\n", shared, re.M | re.S).group(0)
        stage = re.search(r'^STAGE=".*"$', shared, re.M).group(0)
        leave = re.findall(r'^\s*GUEST_LEAVE="; \$VNG_DISK_GUEST_LEAVE"$', src, re.M)
        self.assertEqual(len(leave), 1)
        enter = re.findall(r"^\s*GUEST_ENTER=\$VNG_DISK_GUEST_ENTER$", src, re.M)
        self.assertEqual(len(enter), 1)
        # Disk-only scoping: empty by default, set only inside the rocky branch.
        self.assertEqual(len(re.findall(r"^\s*GUEST_LEAVE=$", src, re.M)), 1)
        branch = re.search(r"^\s*rocky-\*\)\n(.*?)^\s*;;", src, re.M | re.S).group(1)
        self.assertIn('GUEST_LEAVE="; $VNG_DISK_GUEST_LEAVE"', branch)
        names = ["EXEC1", "EXEC2", "EXEC_C", "EXEC_W"]
        lines = []
        for name in names:
            found = re.findall(rf'^\s*{name}="\$GUEST_ENTER && .*"$', src, re.M)
            self.assertEqual(len(found), 1, name)
            lines.append(found[0])
        mark = '; printf "%s\\0" "$EXEC1" "$EXEC2" "$EXEC_C" "$EXEC_W"'
        program = "\n".join([
            f'. "{SCRIPT}"', f"OBSERVER={sh_quote(observer)}", f"PROBE={sh_quote(probe)}",
            f"GUEST_ENV={sh_quote(outdir + '/guest-env.sh')}", f"KERNEL={sh_quote(kernel)}",
            "MODE=timestamps", q, stage, "GUEST_LEAVE=",
            *(enter + leave if leave_line else enter), *lines]) + mark
        out = self.bash_expand(program)
        return dict(zip(names, out.split("\0")))

    def test_each_bpf_exec_ends_with_the_expanded_leave_and_runs_clean(self):
        _, leave = self.helper_values()
        outdir = self.tmp / "out"
        outdir.mkdir()
        (outdir / "guest-env.sh").write_text("BPF_GUEST_READY=1\n")
        libc = "/lib/x86_64-linux-gnu/libc.so.6"
        execs = self.bpf_execs(str(outdir), str(self.bin / "observer"), libc, "rocky-9.9-5.14.0-741.29.1.el9_9.x86_64")
        for name, text in execs.items():
            with self.subTest(exec=name):
                self.assertTrue(text.endswith("; " + leave), text[-120:])
                self.log.write_text("")
                result = self.run_guest(text)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.log.read_text().splitlines()[-2:], ["sync", f"umount {self.mnt}"])
                self.assertIn("guest-release=", result.stdout)
                self.assertTrue(any(self.mnt.glob("*.jsonl")), "payload files missing")
                for f in self.mnt.glob("*"):
                    f.unlink()

    def test_rocky_exec_lengths_stay_under_the_950_byte_guard_with_ci_paths(self):
        ws = "/home/runner/work/p11scope/p11scope"
        kernel = "rocky-9.9-5.14.0-741.29.1.el9_9.x86_64"
        # MODE=timestamps is the longest counter-mode name (bpf_execs sets it).
        execs = self.bpf_execs(f"{ws}/bpf-load-out", f"{ws}/bpf-load-inputs/p11scope",
                               f"{ws}/bpf-load-inputs/verifier-stats-probe.so", kernel)
        longest = max(len(v) for v in execs.values())
        # Measured at 808 (EXEC_C) with these paths; the guard is 950.
        self.assertLess(longest, 950)
        self.assertGreater(longest, 780, "the longest rocky command should be measured, not a short one")
        src = (ROOT / "scripts/check-bpf-load-kernels.sh").read_text()
        for var in ("EXEC1", "EXEC2", "EXEC_C", "EXEC_W"):
            self.assertRegex(src, r'"\$\{#%s\}" -gt 950' % var)

    # (c) the public-CLI inner script, expanded from its real heredoc
    def test_public_cli_inner_script_ends_with_the_expanded_leave(self):
        _, leave = self.helper_values()
        src = (ROOT / "scripts/qualify-public-cli-vng.sh").read_text()
        match = re.search(r'^cat > "\$OUT/inner-disk\.sh" (<<\S+)\n(.*?)^INNER\n', src, re.M | re.S)
        self.assertIsNotNone(match)
        program = "\n".join([f'. "{SCRIPT}"', "REPO=/repo BIN=/bin/p11scope MODULE=", "OUT=/out",
                              "P11SCOPE_STARTUP_BOUND_S=", f"cat {match.group(1)}", match.group(2) + "INNER"])
        generated = self.bash_expand(program)
        self.assertNotIn("VNG_DISK_GUEST_LEAVE", generated, "heredoc must expand, not stay literal")
        self.assertTrue(generated.rstrip("\n").endswith(leave + "\necho INNER-DONE"), generated[-200:])
        tail = leave + "\necho INNER-DONE"
        result = self.run_guest(f"cd /mnt\n{tail}")
        self.assertEqual((result.returncode, result.stdout), (0, "INNER-DONE\n"), result.stderr)

    # (d) writer sweep over scripts/ (sh and py), by real usage
    def test_every_vng_disk_writer_is_known(self):
        users, disk = [], []
        for path in sorted((ROOT / "scripts").rglob("*")):
            if path.suffix not in (".sh", ".py") or path == SCRIPT or path.name == "run-python-suites.py":
                continue
            text = path.read_text()
            rel = str(path.relative_to(ROOT / "scripts"))
            if re.search(r"vng_disk_(create|syncback)|VNG_DISK_GUEST_ENTER", text):
                users.append(rel)
            elif re.search(r'(?<![\w-])--disk\b|/dev/vda', text):
                disk.append(rel)
        self.assertEqual(users, ["check-bpf-load-kernels.sh", "qualify-public-cli-vng.sh"])
        # Separate guest-disk flow with its own try/finally unmount.
        self.assertEqual(disk, ["release-matrix-contract.py"])
        self.assertIn("umount", (ROOT / "scripts/release-matrix-contract.py").read_text())


if __name__ == "__main__":
    unittest.main()
