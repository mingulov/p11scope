#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The vng qualify wrappers propagate guest failures to their exit code.

Drives scripts/qualify-public-cli-vng.sh,
scripts/qualify-inventory-c1b-vng.sh and scripts/ci/run-tree-vng.sh
with a stubbed `vng` (no KVM, no root): the inner guest script never
runs; the stub writes the canned result files a guest would. Scratch
lives under $HOME because the wrappers require their binary and
OUTDIR under /home.

Run: python3 -I tests/python/test_vng_wrapper_exits.py -v
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI_WRAPPER = ROOT / "scripts/qualify-public-cli-vng.sh"
C1B_WRAPPER = ROOT / "scripts/qualify-inventory-c1b-vng.sh"
RUNTREE_WRAPPER = ROOT / "scripts/ci/run-tree-vng.sh"
RUN_TREE_CELLS = (
    "privileged_run_tree_shell_wrapper_shows_grandchild_calls",
    "privileged_run_tree_double_fork_shows_reparented_calls",
    "privileged_run_tree_outliving_child_is_disclosed",
    "privileged_run_tree_many_children_land_exact",
)

# A canned guest: parses --rwdir from the wrapper's vng invocation and
# writes the result files per FAKE_WRAPPER_MODE. Never boots.
FAKE_VNG = r'''#!/bin/sh
case "$1" in --version) echo "virtme-ng 1.41-stub"; exit 0;; esac
out=""
while [ $# -gt 0 ]; do
    case "$1" in
        --rwdir) out="$2"; shift 2;;
        *) shift;;
    esac
done
write_minimal() {
    mkdir -p "$out/minimal-cells"
    echo '{"cell":"stub","pass":true,"qualification":"qualified","detail":"stub"}' > "$out/minimal-cells/results.jsonl"
    echo "minimal_exit=$1" > "$out/minimal.log"
}
write_qual() {
    mkdir -p "$out/cells"; echo "SUMMARY pass=1 fail=0" > "$out/cells/summary.txt"
    echo "qual_exit=$1" > "$out/qual.log"
}
mode="${FAKE_WRAPPER_MODE:-cli-pass-0}"
case "$mode" in
    vng-fail) echo "vng: unknown kernel"; exit 1;;
    hang-no-output) sleep 30; exit 0;;
esac
echo "6.6.157" > "$out/uname.txt"
case "$mode" in
    rt-*)
        mkdir -p "$out/cells"
        for c in shell_wrapper_shows_grandchild_calls double_fork_shows_reparented_calls \
                 outliving_child_is_disclosed many_children_land_exact \
                 unprearmed_shortlived_descendants_reach_high_coverage \
                 unprearmed_shortlived_never_pause_still_learns \
                 unprearmed_shortlived_never_pause_holds_first_mappers \
                 unprearmed_shortlived_parallel_never_pause_covers_waves \
                 arming_exhaustion_still_stages_and_counts non_member_provider_is_never_staged; do
            echo '{"cell":"privileged_run_tree_'$c'","pass":true,"qualification":"qualified","detail":"stub"}'
        done > "$out/cells/results.jsonl"
        echo "SUMMARY pass=10 fail=0" > "$out/cells/summary.txt"
        proof="$out/guest-stage-local.proof"
        tab=$(printf '\t')
        ok_tb="ok${tab}$FAKE_RT_TESTBIN${tab}h${tab}tmpfs"
        ok_ob="ok${tab}$FAKE_RT_OBSERVER${tab}h${tab}tmpfs"
        case "$mode" in
            rt-good) printf '%s\n%s\nSTAGE-OK 2\n' "$ok_tb" "$ok_ob" > "$proof";;
            rt-no-proof) :;;
            rt-no-stage-ok) printf '%s\n%s\n' "$ok_tb" "$ok_ob" > "$proof";;
            rt-stage-zero) printf '%s\n%s\nSTAGE-OK 0\n' "$ok_tb" "$ok_ob" > "$proof";;
            rt-failed-after-ok) printf '%s\n%s\nSTAGE-OK 2\nSTAGE-FAILED late\n' "$ok_tb" "$ok_ob" > "$proof";;
            rt-no-testbin) printf '%s\nSTAGE-OK 1\n' "$ok_ob" > "$proof";;
            rt-no-observer) printf '%s\nSTAGE-OK 1\n' "$ok_tb" > "$proof";;
            rt-skipped-not-ok) printf 'skipped%s%s\n%s\nSTAGE-OK 1\n' "$tab" "$FAKE_RT_TESTBIN" "$ok_ob" > "$proof";;
        esac
        echo "cells-done runtree_exit=0"
        exit 0;;
    cli-pass-*) n="${mode#cli-pass-}";;
    cli-minimal-fail) n=0;;
    cli-smoke-minimal-fail) n=2;;
    cli-minimal-missing) n=0;;
    cli-no-summary) echo "qual_exit=0" > "$out/qual.log"; exit 0;;
    cli-no-qual-exit)
        mkdir -p "$out/cells"; echo "SUMMARY pass=1 fail=0" > "$out/cells/summary.txt"
        echo "no exit recorded" > "$out/qual.log"
        write_minimal 0; exit 0;;
    c1b-pass-*) n="${mode#c1b-pass-}";;
    c1b-no-cells-log) exit 0;;
    c1b-no-cells-exit) echo "no exit recorded" > "$out/cells.log"; exit 0;;
    *) echo "bad fake mode $mode"; exit 3;;
esac
case "$mode" in
    cli-pass-*) write_qual "$n"; write_minimal 0;;
    cli-minimal-fail) write_qual 0; write_minimal 1;;
    cli-smoke-minimal-fail) write_qual 2; write_minimal 1;;
    cli-minimal-missing) write_qual 0;;
    c1b-pass-*)
        { [ "$n" = 0 ] && echo "VERDICT: PASS" || echo "VERDICT: FAIL"; } > "$out/cells.log"
        echo "cells_exit=$n" >> "$out/cells.log";;
esac
'''


class VngWrapperExitTests(unittest.TestCase):
    def test_rocky_leg_disables_microvm(self):
        # The 5.14 vendor kernel has no virtio-mmio, and microvm is
        # MMIO-only, so a rocky guest boots blind and dies silent
        # under it (bpf-kernels run 48137385035). The rocky leg must
        # disable microvm and run vng verbose (kernel console to the
        # log, not /dev/null); mainline legs keep microvm and quiet.
        # Two occurrences each: the rocky branches with and without
        # --append. The rocky leg also refuses by name without
        # virtiofsd (no 9p in 5.14: without the daemon the guest dies
        # in the same silent exit 255).
        text = CLI_WRAPPER.read_text(encoding="utf-8")
        self.assertEqual(text.count("--disable-microvm"), 2)
        self.assertEqual(text.count("--disable-microvm -v"), 2)
        self.assertIn("rocky legs need virtiofsd on the host", text)

    def setUp(self):
        self.assertTrue(CLI_WRAPPER.is_file(), "public-cli vng wrapper is missing")
        self.assertTrue(C1B_WRAPPER.is_file(), "c1b vng wrapper is missing")
        self.assertTrue(RUNTREE_WRAPPER.is_file(), "run-tree vng wrapper is missing")
        # Both wrappers refuse paths outside /home, so the scratch tree
        # lives under $HOME and is removed afterwards.
        self.home_scratch = Path(tempfile.mkdtemp(prefix="vng-wrapper-test-",
                                                  dir=str(Path.home())))
        self.addCleanup(shutil.rmtree, self.home_scratch, True)
        self.temp = tempfile.TemporaryDirectory(prefix="vng-wrapper-bin-")
        self.addCleanup(self.temp.cleanup)
        staged = Path(self.temp.name) / "bin"
        staged.mkdir()
        vng = staged / "vng"
        vng.write_text(FAKE_VNG)
        vng.chmod(0o700)
        self.staged_bin = staged
        binary = self.home_scratch / "p11scope"
        binary.write_text("#!/bin/sh\nexit 0\n")
        binary.chmod(0o700)
        self.binary = binary
        observer = self.home_scratch / "observer"
        observer.write_text("#!/bin/sh\nexit 0\n")
        observer.chmod(0o700)
        self.observer = observer
        # The run-tree wrapper stages the booted kernel's config from a
        # one-config cache entry.
        cache_boot = self.home_scratch / "vng-cache" / "v6.6.157" / "amd64" / "boot"
        cache_boot.mkdir(parents=True)
        (cache_boot / "config-6.6.157").write_text("CONFIG_LTO=y\n")
        self.vng_cache = self.home_scratch / "vng-cache"

    def run_wrapper(self, wrapper, *extra, mode, extra_env=None):
        # VNG_BOOT_WATCH_TEST skips the helper's live KVM probe: these
        # tests pin exit plumbing with a stubbed vng, and KVM is not
        # openable on CI script lanes. The probe itself is covered by
        # tests/python/test_vng_boot_watch.py.
        env = dict(os.environ, FAKE_WRAPPER_MODE=mode,
                   VNG_BOOT_WATCH_TEST="1")
        if extra_env:
            env.update(extra_env)
        env["PATH"] = str(self.staged_bin) + os.pathsep + env["PATH"]
        out = self.home_scratch / ("out-" + mode.replace("/", "-"))
        command = [str(wrapper), "v6.6.157", str(self.binary), str(out), *extra]
        return subprocess.run(command, capture_output=True, text=True,
                              timeout=60, env=env), out

    def test_cli_pass_exit_zero(self):
        result, _ = self.run_wrapper(CLI_WRAPPER, mode="cli-pass-0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("vng_exit=0", result.stdout)

    def test_cli_keeps_exit_two_for_nonqualifying_smoke(self):
        result, _ = self.run_wrapper(CLI_WRAPPER, mode="cli-pass-2")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("vng_exit=0", result.stdout)

    def test_cli_fail_exits_one(self):
        result, _ = self.run_wrapper(CLI_WRAPPER, mode="cli-pass-1")
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_cli_vng_failure_exits_nonzero(self):
        result, _ = self.run_wrapper(CLI_WRAPPER, mode="vng-fail")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("vng_exit=1", result.stdout)

    def test_cli_missing_summary_exits_nonzero(self):
        result, _ = self.run_wrapper(CLI_WRAPPER, mode="cli-no-summary")
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_cli_missing_qual_exit_exits_nonzero(self):
        result, _ = self.run_wrapper(CLI_WRAPPER, mode="cli-no-qual-exit")
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_cli_minimal_failure_exits_one(self):
        result, _ = self.run_wrapper(CLI_WRAPPER, mode="cli-minimal-fail")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("minimal setcap leg failed", result.stderr)

    def test_cli_minimal_failure_dominates_smoke(self):
        result, _ = self.run_wrapper(CLI_WRAPPER, mode="cli-smoke-minimal-fail")
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_cli_minimal_missing_results_exit_nonzero(self):
        result, _ = self.run_wrapper(CLI_WRAPPER, mode="cli-minimal-missing")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("minimal-cells/results.jsonl", result.stderr)

    def test_cli_silent_hang_trips_the_boot_watchdog(self):
        # Same zero-byte signature as the run-tree leg: a silent vng
        # must trip VNG_BOOT_TIMEOUT fast (the wrapper maps the
        # helper's exit 2 to its documented vng-failure exit 1).
        extra = {"VNG_BOOT_TIMEOUT_S": "3"}
        start = time.monotonic()
        result, out = self.run_wrapper(CLI_WRAPPER, mode="hang-no-output",
                                       extra_env=extra)
        elapsed = time.monotonic() - start
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("VNG_BOOT_TIMEOUT", result.stderr)
        self.assertTrue((out / "vng-boot-diag.log").is_file(),
                        f"diag missing; stderr: {result.stderr}")
        self.assertLess(elapsed, 25, f"watchdog did not trip fast: {elapsed:.1f}s")

    def test_c1b_pass_and_fail_propagate(self):
        result, _ = self.run_wrapper(C1B_WRAPPER, mode="c1b-pass-0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("vng_exit=0", result.stdout)
        result, _ = self.run_wrapper(C1B_WRAPPER, mode="c1b-pass-1")
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_c1b_vng_failure_exits_nonzero(self):
        result, _ = self.run_wrapper(C1B_WRAPPER, mode="vng-fail")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("vng_exit=1", result.stdout)

    def test_c1b_missing_results_exit_nonzero(self):
        for mode in ("c1b-no-cells-log", "c1b-no-cells-exit"):
            with self.subTest(mode=mode):
                result, _ = self.run_wrapper(C1B_WRAPPER, mode=mode)
                self.assertEqual(result.returncode, 1, result.stderr)

    def test_c1b_silent_hang_trips_the_boot_watchdog(self):
        # Same zero-byte signature as the run-tree leg: a silent vng
        # must trip VNG_BOOT_TIMEOUT fast (exit 1 is this wrapper's
        # documented vng-failure code).
        extra = {"VNG_BOOT_TIMEOUT_S": "3"}
        start = time.monotonic()
        result, out = self.run_wrapper(C1B_WRAPPER, mode="hang-no-output",
                                       extra_env=extra)
        elapsed = time.monotonic() - start
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("VNG_BOOT_TIMEOUT", result.stderr)
        self.assertTrue((out / "vng-boot-diag.log").is_file(),
                        f"diag missing; stderr: {result.stderr}")
        self.assertLess(elapsed, 25, f"watchdog did not trip fast: {elapsed:.1f}s")

    def run_runtree(self, mode, id_stub=None, extra_env=None):
        # The run-tree wrapper takes TESTBIN OUTDIR KERNEL and stages
        # the kernel config from RUN_TREE_VNG_CACHE. inner.sh is
        # generated before vng runs, so even a vng failure leaves it
        # behind for inspection.
        staged = Path(self.temp.name) / "bin"
        if id_stub is not None:
            stub = staged / "id"
            stub.write_text(id_stub)
            stub.chmod(0o700)
            self.addCleanup(stub.unlink)
        env = dict(os.environ, FAKE_WRAPPER_MODE=mode,
                   RUN_TREE_VNG_CACHE=str(self.vng_cache),
                   RUN_TREE_OBSERVER=str(self.observer),
                   VNG_BOOT_WATCH_TEST="1")
        if extra_env:
            env.update(extra_env)
        env["PATH"] = str(self.staged_bin) + os.pathsep + env["PATH"]
        out = self.home_scratch / ("out-runtree-" + mode.replace("/", "-"))
        command = [str(RUNTREE_WRAPPER), str(self.binary), str(out), "v6.6.157"]
        return subprocess.run(command, capture_output=True, text=True,
                              timeout=120, env=env), out

    def test_runtree_inner_names_the_host_drop_target(self):
        # The guest has no sudo session, so the wrapper bakes the
        # invoking ids into inner.sh as the owned-child drop target
        # (the qualify-public-cli.sh RUNUID/RUNGID precedent). Without
        # them every guest cell refuses with "root observer requires a
        # valid non-root SUDO_UID".
        id_stub = "#!/bin/sh\nif [ \"$1\" = -g ]; then echo 1002; else echo 1001; fi\n"
        result, out = self.run_runtree("vng-fail", id_stub=id_stub)
        inner = out / "inner.sh"
        self.assertTrue(inner.is_file(),
                        f"inner.sh missing; wrapper said: {result.stderr}")
        body = inner.read_text(encoding="utf-8")
        self.assertIn("SUDO_UID='1001'", body)
        self.assertIn("SUDO_GID='1002'", body)
        # The dropped child must traverse the guest workdir: the
        # root-owned mode-700 tmpfs would refuse it with EACCES.
        self.assertIn('chown "$SUDO_UID:$SUDO_GID" "$T"', body)

    def test_runtree_inner_stages_guest_inputs_fail_closed(self):
        # The guest copies its inputs onto tmpfs through the shared
        # stager before the cells and aborts (exit 2, no cells-done)
        # when staging fails, never running the cells on 9p.
        result, out = self.run_runtree("vng-fail")
        body = (out / "inner.sh").read_text(encoding="utf-8")
        self.assertIn("guest-stage-local.sh", body)
        self.assertIn("--proof \"$OUT/guest-stage-local.proof\"", body)
        for flag in ("--softhsm", '--bin "$TESTBIN"', '--bin "$OBSERVER"'):
            self.assertIn(flag, body)
        stage = body.index('bash "$STAGER"')
        self.assertIn("|| {", body[stage:stage + 120])
        self.assertLess(stage, body.index('"$RUNNER"'))

    def run_runtree_gate(self, mode):
        result, out = self.run_runtree(mode, extra_env={
            "FAKE_RT_TESTBIN": str(self.binary.resolve()),
            "FAKE_RT_OBSERVER": str(self.observer.resolve())})
        return result

    def test_runtree_gate_passes_with_a_complete_proof(self):
        result = self.run_runtree_gate("rt-good")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("PASS", result.stdout)

    def test_runtree_gate_refuses_a_bad_proof(self):
        for mode in ("rt-no-proof", "rt-no-stage-ok", "rt-stage-zero",
                     "rt-failed-after-ok", "rt-no-testbin", "rt-no-observer",
                     "rt-skipped-not-ok"):
            with self.subTest(mode=mode):
                result = self.run_runtree_gate(mode)
                self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
                self.assertIn("were not staged on tmpfs", result.stderr)

    def test_runtree_refuses_a_root_invoker_without_a_drop_target(self):
        # A root invoker names no non-root account: fail fast in the
        # harness instead of baking SUDO_UID=0 for the cells to refuse.
        id_stub = "#!/bin/sh\necho 0\n"
        result, out = self.run_runtree("vng-fail", id_stub=id_stub)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("non-root", result.stderr)
        self.assertFalse((out / "inner.sh").is_file())

    def test_runtree_silent_hang_trips_the_boot_watchdog_fast(self):
        # The CI zero-byte hang (privileged 43426725707 run-tree
        # v6.6.157: qemu SIGTERM'd by the 1200s timeout with 0 guest
        # bytes): a vng that stays silent must trip a NAMED boot
        # failure within the boot deadline, with a diagnostics file,
        # instead of riding the blind 1200s timeout. The stub sleeps
        # 30s silent; the watchdog deadline here is 3s.
        extra = {"VNG_BOOT_TIMEOUT_S": "3"}
        start = time.monotonic()
        result, out = self.run_runtree("hang-no-output", extra_env=extra)
        elapsed = time.monotonic() - start
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("VNG_BOOT_TIMEOUT", result.stderr)
        diag = out / "vng-boot-diag.log"
        self.assertTrue(diag.is_file(), f"diag missing; stderr: {result.stderr}")
        self.assertLess(elapsed, 25, f"watchdog did not trip fast: {elapsed:.1f}s")


if __name__ == "__main__":
    unittest.main()
