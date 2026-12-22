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
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources

HELPER = ROOT / "scripts/ci/guest-stage-local.sh"

FAKE_MOUNT = """#!/bin/sh
echo "$@" >> "$FAKE_MOUNT_LOG"
case "$1" in
    --bind) [ -z "${FAKE_BIND_FAIL:-}" ] || exit 1
            [ -z "${FAKE_PROOF_SWAP:-}" ] || { rm -f "$FAKE_PROOF_SWAP"; mkdir "$FAKE_PROOF_SWAP"; };;
    -t) [ -z "${FAKE_WORK_MOUNT_FAIL:-}" ] || exit 1;;
esac
exit 0
"""
FAKE_CP_CORRUPT = """#!/bin/sh
/bin/cp "$@" || exit 1
for last; do :; done
printf 'x' >> "$last"
"""
FAKE_CP_FAIL = """#!/bin/sh
exit 1
"""
FAKE_LDD_MISSING = """#!/bin/sh
echo "	libgone.so.9 => not found"
"""
FAKE_LDD_FAIL = """#!/bin/sh
echo "ldd: boom" >&2
exit 1
"""
# stat: the staging workdir ($FAKE_WORK) reports the real type; every other
# path is "tmpfs" unless FAKE_STAT_MODE says it failed or is still on 9p.
FAKE_STAT = """#!/bin/sh
for last; do :; done
if [ "$last" = "$FAKE_WORK" ]; then exec /usr/bin/stat "$@"; fi
case "${FAKE_STAT_MODE:-}" in
    fail) exit 1;;
    ninep) echo 9p; exit 0;;
esac
exec /usr/bin/stat "$@"
"""
# sha256sum: call number FAKE_SHA_FLIP_AT returns a different digest.
FAKE_SHA = """#!/bin/sh
n=$(cat "$FAKE_SHA_COUNT" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$FAKE_SHA_COUNT"
if [ "$n" = "${FAKE_SHA_FLIP_AT:-0}" ]; then
    echo "0000000000000000000000000000000000000000000000000000000000000000  $2"; exit 0
fi
exec /usr/bin/sha256sum "$@"
"""
FAKE_REALPATH_FAIL = """#!/bin/sh
for last; do :; done
case "$last" in *unresolvable*) exit 1;; esac
exec /usr/bin/realpath "$@"
"""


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
        self.script2 = self.dir / "tool2.sh"
        self.script2.write_text("#!/bin/sh\nexit 1\n")
        self.script2.chmod(0o755)
        self.fstype = subprocess.run(["stat", "-f", "-c", "%T", str(self.dir)],
                                     capture_output=True, text=True).stdout.strip()

    def install(self, name, text):
        path = self.bin / name
        path.write_text(text)
        path.chmod(0o755)

    def run_helper(self, *args, env_extra=None, path_dir=None):
        env = dict(os.environ, GUEST_STAGE_TEST="1",
                   GUEST_STAGE_EXPECT_FSTYPE=self.fstype,
                   FAKE_MOUNT_LOG=str(self.mount_log),
                   FAKE_WORK=str(self.work),
                   FAKE_SHA_COUNT=str(self.dir / "sha.count"))
        env["PATH"] = (path_dir or str(self.bin)) + os.pathsep + env["PATH"]
        if env_extra:
            env.update(env_extra)
        cmd = [str(HELPER), "--proof", str(self.proof), "--work", str(self.work), *args]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)

    def proof_lines(self):
        return self.proof.read_text().splitlines() if self.proof.is_file() else []

    def assert_failed_closed(self, result, name):
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(f"ERROR {name}:", result.stderr)
        lines = self.proof_lines()
        if self.proof.is_file():
            self.assertIn(f"STAGE-FAILED {name}", lines)
        self.assertFalse([l for l in lines if l.startswith("STAGE-OK")], lines)

    def test_happy_path_stages_closure_and_writes_proof(self):
        ls = os.path.realpath("/bin/ls")
        result = self.run_helper("--bin", "/bin/sh", "--bin", ls, "--bin", str(self.script),
                                 "--bin-opt", str(self.dir / "absent"),
                                 "--bin-opt", str(self.script2),
                                 "--file", str(self.data))
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = self.proof_lines()
        self.assertRegex(lines[-1], r"^STAGE-OK [1-9][0-9]*$")
        ok = [l.split("\t") for l in lines if l.startswith("ok\t")]
        staged = [row[2] for row in ok]
        self.assertEqual(len(staged), len(set(staged)), "a path was staged twice")
        self.assertEqual(int(lines[-1].split()[1]), len(ok))
        for need in (os.path.realpath("/bin/sh"), ls, str(self.script.resolve()),
                     str(self.script2.resolve()), str(self.data.resolve()),
                     os.path.realpath("/etc/ld.so.cache")):
            self.assertIn(need, staged)
        self.assertTrue([p for p in staged if "libc.so" in p], staged)
        for row in ok:
            self.assertEqual(len(row), 5)
            self.assertEqual(len(row[3]), 64)
            self.assertEqual(row[4], self.fstype)
        # The bare dynamic loader line of ldd is staged too (awk branch 2).
        loader = [l for l in subprocess.run(["ldd", "/bin/sh"], capture_output=True,
                                            text=True).stdout.split("\n")
                  if l.strip().startswith("/")]
        self.assertTrue(loader, "no bare loader line in ldd /bin/sh on this host")
        loader_path = os.path.realpath(loader[0].split()[0])
        self.assertIn(loader_path, staged)
        labels = {r[2]: r[1] for r in ok}
        self.assertEqual(labels[loader_path], "lib")
        self.assertEqual(labels[os.path.realpath("/etc/ld.so.cache")], "ld.so.cache")
        self.assertIn("skipped\t-\t" + str(self.dir / "absent"), lines)
        binds = [l.split(" ", 1)[1] for l in self.mount_log.read_text().splitlines()
                 if l.startswith("--bind")]
        self.assertEqual(len(binds), len(ok))
        self.assertEqual(len(binds), len({b.split(" ")[1] for b in binds}), "double bind")
        for p in staged:
            self.assertTrue([b for b in binds if b.endswith(" " + p)], p)

    def test_softhsm_candidates_equal_the_cells_probe_list(self):
        def paths(text):
            return re.findall(r'"?(/usr/lib[^"\s]*libsofthsm2\.so)"?', text)
        helper = HELPER.read_text()
        block = helper[helper.index("SOFTHSM_CANDIDATES=("):]
        block = block[:block.index(")\n")]
        rust = splitsources.join_parts(ROOT, "tests/run_tree.rs")
        fn = rust[rust.index("fn softhsm_path()"):]
        fn = fn[:fn.index("panic!")]
        self.assertEqual(paths(block), paths(fn))
        self.assertEqual(len(paths(fn)), 2)

    def test_softhsm_stages_the_first_existing_candidate_only(self):
        first = self.dir / "first.so"
        second = self.dir / "second.so"
        first.write_text("a")
        second.write_text("b")
        result = self.run_helper("--softhsm", env_extra={
            "GUEST_STAGE_SOFTHSM_CANDIDATES": f"{self.dir}/nope.so {first} {second}"})
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [l.split("\t") for l in self.proof_lines() if l.startswith("ok\t")]
        staged = [r[2] for r in rows]
        self.assertIn(str(first.resolve()), staged)
        self.assertEqual({r[2]: r[1] for r in rows}[str(first.resolve())], "softhsm")
        self.assertNotIn(str(second.resolve()), staged)

    def test_labels_are_recorded_and_merge_on_a_shared_path(self):
        # /bin/sh and a second label on the same realpath: one row, both labels.
        sh = os.path.realpath("/bin/sh")
        result = self.run_helper("--bin", "sh=/bin/sh", "--bin-opt", "dash=" + sh,
                                 "--bin-opt", "gone=" + str(self.dir / "absent"),
                                 "--file", "data=" + str(self.data))
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = self.proof_lines()
        rows = {l.split("\t")[2]: l.split("\t")[1] for l in lines if l.startswith("ok\t")}
        self.assertEqual(rows[sh], "sh,dash")
        self.assertEqual(rows[str(self.data.resolve())], "data")
        self.assertIn("skipped\tgone\t" + str(self.dir / "absent"), lines)

    def test_exact_path_dedupe_not_substring(self):
        # "/x y" staged first must not swallow a later "/x".
        spaced = self.dir / "x y"
        spaced.write_text("1")
        plain = self.dir / "x"
        plain.write_text("2")
        result = self.run_helper("--file", str(spaced), "--file", str(plain))
        self.assertEqual(result.returncode, 0, result.stderr)
        staged = [l.split("\t")[2] for l in self.proof_lines() if l.startswith("ok\t")]
        self.assertIn(str(spaced.resolve()), staged)
        self.assertIn(str(plain.resolve()), staged)

    def test_fstype_override_is_ignored_outside_the_test_seam(self):
        # Fake root id, no GUEST_STAGE_TEST: the asserted type stays tmpfs.
        self.install("id", "#!/bin/sh\necho 0\n")
        env = dict(os.environ, GUEST_STAGE_EXPECT_FSTYPE=self.fstype,
                   FAKE_MOUNT_LOG=str(self.mount_log))
        env.pop("GUEST_STAGE_TEST", None)
        env["PATH"] = str(self.bin) + os.pathsep + env["PATH"]
        result = subprocess.run([str(HELPER), "--proof", str(self.proof), "--work",
                                 str(self.work), "--file", str(self.data)],
                                capture_output=True, text=True, timeout=60, env=env)
        if self.fstype == "tmpfs":
            self.skipTest("scratch is tmpfs: override indistinguishable")
        self.assert_failed_closed(result, "work-fstype")
        self.assertIn("want tmpfs", result.stderr)

    def test_softhsm_missing_fails_closed(self):
        result = self.run_helper("--softhsm", env_extra={
            "GUEST_STAGE_SOFTHSM_CANDIDATES": f"{self.dir}/nope.so"})
        self.assert_failed_closed(result, "softhsm-missing")

    def test_softhsm_not_probed_without_the_flag(self):
        result = self.run_helper("--file", str(self.data), env_extra={
            "GUEST_STAGE_SOFTHSM_CANDIDATES": f"{self.dir}/nope.so"})
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_usage_arms(self):
        for args, detail in (
                (["--bogus"], "unknown argument"),
                (["--proof"], "--proof needs"),
                (["--work"], "--work needs"),
                (["--bin"], "--bin needs"),
                (["--bin-opt"], "--bin-opt needs"),
                (["--file"], "--file needs"),
                (["--work", str(self.work)], "--proof is required"),
                (["--proof", str(self.proof)], "--work is required")):
            with self.subTest(args=args):
                result = subprocess.run([str(HELPER), *args], capture_output=True,
                                        text=True, timeout=60)
                self.assertEqual(result.returncode, 2)
                self.assertIn("ERROR usage", result.stderr)
                self.assertIn(detail, result.stderr)

    def test_unwritable_proof_fails_closed(self):
        self.proof = self.dir / "no-such-dir" / "proof"
        result = self.run_helper("--file", str(self.data))
        self.assert_failed_closed(result, "proof-unwritable")

    def test_missing_tool_fails_closed(self):
        for tool in ("ldd", "sha256sum", "stat", "realpath", "mount", "awk"):
            with self.subTest(tool=tool):
                tools = self.dir / f"tools-{tool}"
                tools.mkdir()
                for other in ("ldd", "sha256sum", "stat", "realpath", "mount", "awk"):
                    if other != tool:
                        (tools / other).symlink_to(shutil.which(other))
                env = dict(os.environ, GUEST_STAGE_TEST="1", PATH=str(tools))
                result = subprocess.run(
                    ["/bin/bash", str(HELPER), "--proof", str(self.proof), "--work",
                     str(self.work), "--file", str(self.data)],
                    capture_output=True, text=True, timeout=60, env=env)
                self.assert_failed_closed(result, "missing-tool")
                self.assertIn(tool, result.stderr)

    def test_work_mkdir_failure_fails_closed(self):
        self.work = self.data / "child"  # parent is a regular file
        result = self.run_helper("--file", str(self.data))
        self.assert_failed_closed(result, "work-mkdir")

    def test_work_mount_failure_fails_closed(self):
        result = self.run_helper("--file", str(self.data),
                                 env_extra={"FAKE_WORK_MOUNT_FAIL": "1"})
        self.assert_failed_closed(result, "work-mount")

    def test_work_filesystem_stat_failure_fails_closed(self):
        self.install("stat", "#!/bin/sh\nexit 1\n")
        self.assert_failed_closed(self.run_helper("--file", str(self.data)), "work-fstype")
        self.assertIn("stat failed", self.run_helper("--file", str(self.data)).stderr)

    def test_work_filesystem_mismatch_fails_closed(self):
        result = self.run_helper("--file", str(self.data),
                                 env_extra={"GUEST_STAGE_EXPECT_FSTYPE": "tmpfs-not-here"})
        self.assert_failed_closed(result, "work-fstype")
        self.assertIn("want tmpfs-not-here", result.stderr)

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

    def test_unresolvable_path_fails_closed(self):
        odd = self.dir / "unresolvable.txt"
        odd.write_text("x")
        self.install("realpath", FAKE_REALPATH_FAIL)
        self.assert_failed_closed(self.run_helper("--file", str(odd)), "unresolvable")

    def test_directory_is_not_a_file(self):
        self.assert_failed_closed(self.run_helper("--file", str(self.dir)), "not-a-file")

    def test_failed_copy_fails_closed(self):
        self.install("cp", FAKE_CP_FAIL)
        self.assert_failed_closed(self.run_helper("--file", str(self.data)), "copy-failed")

    def test_corrupt_copy_fails_closed(self):
        self.install("cp", FAKE_CP_CORRUPT)
        self.assert_failed_closed(self.run_helper("--file", str(self.data)), "copy-differs")

    def test_copy_digest_mismatch_fails_closed(self):
        # The second digest of the first file (the copy) differs.
        self.install("sha256sum", FAKE_SHA)
        result = self.run_helper("--file", str(self.data), env_extra={"FAKE_SHA_FLIP_AT": "2"})
        self.assert_failed_closed(result, "copy-differs")

    def test_failed_bind_fails_closed(self):
        result = self.run_helper("--file", str(self.data), env_extra={"FAKE_BIND_FAIL": "1"})
        self.assert_failed_closed(result, "bind-failed")

    def test_post_bind_stat_failure_fails_closed(self):
        self.install("stat", FAKE_STAT)
        result = self.run_helper("--file", str(self.data), env_extra={"FAKE_STAT_MODE": "fail"})
        self.assert_failed_closed(result, "fstype-failed")

    def test_path_still_on_9p_after_bind_fails_closed(self):
        self.install("stat", FAKE_STAT)
        result = self.run_helper("--file", str(self.data), env_extra={"FAKE_STAT_MODE": "ninep"})
        self.assert_failed_closed(result, "not-tmpfs")
        self.assertIn("is 9p after bind", result.stderr)

    def test_bytes_changed_after_bind_fails_closed(self):
        # --file only: two staged files (ld.so.cache, data) take digest
        # calls 1-4 for copying; call 5 is the first post-bind re-check.
        self.install("sha256sum", FAKE_SHA)
        result = self.run_helper("--file", str(self.data), env_extra={"FAKE_SHA_FLIP_AT": "5"})
        self.assert_failed_closed(result, "bound-differs")

    def test_proof_write_failure_fails_closed(self):
        # The fake bind replaces the proof file with a directory, so the
        # single end-of-run proof write cannot succeed: no exit 0.
        result = self.run_helper("--file", str(self.data),
                                 env_extra={"FAKE_PROOF_SWAP": str(self.proof)})
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("ERROR proof-write:", result.stderr)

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

    def test_run_tree_wrapper_calls_the_stager(self):
        text = (ROOT / "scripts/ci/run-tree-vng.sh").read_text(encoding="utf-8")
        self.assertIn("guest-stage-local.sh", text)


if __name__ == "__main__":
    unittest.main()
