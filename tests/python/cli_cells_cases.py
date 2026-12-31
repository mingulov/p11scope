#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Cases shared by the two CLI cell executors (module-only and witness).

scripts/ci/run-*-cli.sh runs its cells on the current machine with
exact-positive judging, and scripts/ci/*-cli-vng.sh runs that runner inside
one virtme-ng guest. A suite mixes CliCellsCases into a TestCase and names
its scripts, cells and environment. The cases run the runner with a fake
test binary, and drive the guest script with a stubbed `vng` that writes
canned guest artifacts (no KVM, no root): every exit code is covered,
including the harness-error arms. Not a suite itself.
"""

import json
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
CURATION = ROOT / "scripts/run-privileged-lib-tests.sh"

# A canned guest: parses --run/--rwdir from the script's vng invocation
# and writes the artifacts a real guest would, per FAKE_VNG_MODE. Never
# boots. Cells come from FAKE_CELLS_FILE, one per line.
FAKE_VNG = r'''#!/bin/sh
case "$1" in --version) echo "virtme-ng 1.41-stub"; exit 0;; esac
ARGS="$*"; kernel=""; out=""
while [ $# -gt 0 ]; do
    case "$1" in
        --run) kernel="$2"; shift 2;;
        --rwdir) out="$2"; shift 2;;
        *) shift;;
    esac
done
mode="${FAKE_VNG_MODE:-all-pass}"
if [ "$mode" = "rc1" ]; then echo "vng: cannot boot"; exit 1; fi
if [ "$mode" = "hang-no-output" ]; then sleep 30; exit 0; fi
[ -n "${FAKE_VNG_ARGS:-}" ] && printf '%s\n' "$ARGS" > "$FAKE_VNG_ARGS"
release="${kernel#v}"
[ "$mode" = "wrong-kernel" ] && release="9.9.9"
[ "$mode" = "rc-triplet" ] && release="7.4.0-070400rc1-generic"
[ "$mode" = "rc-mismatch" ] && release="7.4.0-070400rc2-generic"
[ "$mode" = "final-triplet" ] && release="7.4.0-070400-generic"
echo "$release" > "$out/uname.txt"
if [ "$mode" != "no-results" ]; then
    mkdir -p "$out/cells"
    : > "$out/cells/results.jsonl"
    i=0
    while IFS= read -r cell; do
        [ -z "$cell" ] && continue
        if [ "$mode" = "truncated" ] && [ "$i" = 1 ]; then i=$((i + 1)); continue; fi
        pass=true; qual=qualified; detail="rc=0 42ms ok"
        if { [ "$mode" = "one-fail" ] || [ "$mode" = "rows-fail-exit-zero" ]; } \
            && [ "$i" = 1 ]; then
            pass=false; qual=failed; detail="rc=101 42ms: FAILED"
        fi
        if [ "$mode" = "one-intermittent" ] && [ "$i" = 0 ]; then
            pass=false; qual=expected-failure
            detail="typed witness_keep_proof_withheld (rc=101 42ms)"
        fi
        if [ "$mode" = "intermittent-elsewhere" ] && [ "$i" = 1 ]; then
            pass=false; qual=expected-failure
            detail="typed witness_keep_proof_withheld (rc=101 42ms)"
        fi
        case " ${FAKE_KNOWN_FAILING:-} " in *" $cell "*)
            pass=false; qual=expected-failure
            detail="typed (rc=101 42ms)";;
        esac
        printf '{"cell": "%s", "pass": %s, "detail": "%s", "qualification": "%s"}\n' \
            "$cell" "$pass" "$detail" "$qual" >> "$out/cells/results.jsonl"
        i=$((i + 1))
    done < "$FAKE_CELLS_FILE"
    echo "SUMMARY" > "$out/cells/summary.txt"
fi
if [ "$mode" = "no-finish" ]; then exit 0; fi
code=0
if [ "$mode" = "one-fail" ] || [ "$mode" = "truncated" ]; then code=1; fi
if [ "$mode" = "rows-pass-exit-one" ]; then code=1; fi
echo "cells-done witness_exit=$code"
'''


# A fake cell test binary: logs every call with what the runner handed it.
# FAKE_BIN_MODE picks how the selection or the run goes wrong.
FAKE_TESTBIN = r'''#!/bin/sh
for arg in "$@"; do
    if [ "$arg" = --list ]; then
        [ "${FAKE_BIN_MODE:-}" = drift ] || echo "one: test"
        exit 0
    fi
done
printf 'bin %s | tmpdir-mode=%s sudo=%s:%s\n' "$*" "$(stat -c %a "$TMPDIR")" \
    "${SUDO_UID:-}" "${SUDO_GID:-}" >> "$FAKE_LOG"
printf 'tmpdir %s\n' "$TMPDIR" >> "$FAKE_LOG"
if [ "${FAKE_BIN_MODE:-}" = ignored ]; then
    echo "test result: ok. 0 passed; 0 failed; 1 ignored"
else
    echo "test result: ok. 1 passed; 0 failed; 0 ignored"
fi
'''


def integration_cells(text, source):
    """The curated entries of one test file in INTEGRATION_TESTS."""
    cells, inside = [], False
    for line in text.splitlines():
        if line.startswith("INTEGRATION_TESTS=("):
            inside = True
            continue
        if inside and line == ")":
            break
        if inside and line.startswith(source + ":"):
            cells.append(line.split(":", 1)[1])
    return cells


class CliCellsCases:
    """The suite sets NAME (module-only or witness), SOURCE (the Rust test
    file), TEST_HOOK, CACHE_ENV, TESTBIN, SCRATCH_MODE, DROP_TARGET and
    INTERMITTENT. The cells are the curated entries of SOURCE, without those
    that hold a NOT_RUN part in their name."""

    NOT_RUN = None

    @property
    def EXPECTED_CELLS(self):
        curated = integration_cells(CURATION.read_text(encoding="utf-8"), self.SOURCE)
        return [cell for cell in curated if not (self.NOT_RUN and self.NOT_RUN in cell)]

    def setUp(self):
        self.runner = ROOT / f"scripts/ci/run-{self.NAME}-cli.sh"
        self.script = ROOT / f"scripts/ci/{self.NAME}-cli-vng.sh"
        for path in (self.runner, self.script):
            self.assertTrue(os.access(path, os.X_OK), f"{path.name} is not executable")
        self.temp = tempfile.TemporaryDirectory(prefix=f"{self.NAME}-cli-vng-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.bin = self.work / "bin"
        self.bin.mkdir()
        vng = self.bin / "vng"
        vng.write_text(FAKE_VNG)
        vng.chmod(0o700)
        cells_file = self.work / "cells.txt"
        cells_file.write_text("\n".join(self.EXPECTED_CELLS) + "\n")
        self.cells_file = cells_file
        self.testbin = self.work / self.TESTBIN
        self.testbin.write_text(FAKE_TESTBIN)
        self.testbin.chmod(0o700)
        self.log = self.work / "calls.log"
        # Hermetic vng cache for the stubbed runs below (all use v6.6.157):
        # the script stages the booted kernel's config, so the tests must
        # not depend on the ambient $HOME cache (absent on CI script runners).
        default_cache = self.work / "vng-cache-default"
        config_path = default_cache / "v6.6.157/amd64/boot/config-6.6.157-test"
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text("CONFIG_LTO_NONE=y\n")
        self.default_cache = default_cache

    def run_script(self, *args, mode="all-pass", extra_env=None):
        # VNG_BOOT_WATCH_TEST skips the helper's live KVM probe: these
        # tests pin exit plumbing with a stubbed vng, and KVM is not
        # openable on CI script lanes. The probe itself is covered by
        # tests/python/test_vng_boot_watch.py.
        env = dict(os.environ, FAKE_VNG_MODE=mode,
                   FAKE_CELLS_FILE=str(self.cells_file),
                   VNG_BOOT_WATCH_TEST="1")
        env[self.TEST_HOOK] = "1"
        env[self.CACHE_ENV] = str(self.default_cache)
        if extra_env:
            env.update(extra_env)
        env["PATH"] = str(self.bin) + os.pathsep + env["PATH"]
        out = self.work / "out"
        command = [str(self.script), str(self.testbin), str(out), *args]
        return subprocess.run(command, capture_output=True, text=True,
                              timeout=120, env=env), out

    def stub(self, name, body):
        path = self.bin / name
        path.write_text(body)
        path.chmod(0o700)
        self.addCleanup(path.unlink, missing_ok=True)

    def fake_env(self, mode=""):
        return dict(os.environ, FAKE_LOG=str(self.log), FAKE_BIN_MODE=mode,
                    PATH=str(self.bin) + os.pathsep + os.environ["PATH"])

    def run_runner(self, mode=""):
        """Run the runner as a pretended root against the fake binary."""
        self.stub("id", "#!/bin/sh\necho 0\n")
        self.stub("timeout", '#!/bin/sh\nprintf "timeout %s\\n" "$1" >> "$FAKE_LOG"\n'
                             'shift\nexec "$@"\n')
        out = self.work / "host-out"
        result = subprocess.run([str(self.runner), str(self.testbin), str(out)],
                                capture_output=True, text=True, timeout=60,
                                env=self.fake_env(mode))
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        return result, out, lines

    def test_cells_are_exact_and_curated(self):
        listed = subprocess.run([str(self.runner), "--list-cells"],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(listed.returncode, 0, listed.stderr)
        cells = self.EXPECTED_CELLS
        self.assertTrue(cells, "no curated cells")
        self.assertEqual(len(cells), len(set(cells)), "a cell is curated twice")
        self.assertEqual(listed.stdout.split(), cells,
                         "the executed set must equal the curated INTEGRATION_TESTS entries")

    def test_runner_runs_each_cell_alone_with_a_private_tmpdir(self):
        result, out, lines = self.run_runner()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            [line for line in lines if line.startswith("bin ")],
            [f"bin --exact --ignored {cell} --nocapture --test-threads=1 | "
             f"tmpdir-mode={self.SCRATCH_MODE} sudo={os.environ.get('SUDO_UID', '')}:"
             f"{os.environ.get('SUDO_GID', '')}" for cell in self.EXPECTED_CELLS])
        self.assertEqual(lines.count("timeout 300"), len(self.EXPECTED_CELLS))
        for line in lines:
            if line.startswith("tmpdir "):
                self.assertFalse(Path(line.split(" ", 1)[1]).exists(),
                                 "the private TMPDIR is left behind")
        rows = [json.loads(line) for line in
                (out / "results.jsonl").read_text().splitlines()]
        self.assertEqual([row["cell"] for row in rows], self.EXPECTED_CELLS)
        self.assertIn("terminal_rows_valid=True", (out / "summary.txt").read_text())

    def test_runner_fails_a_cell_that_ran_nothing(self):
        result, out, _ = self.run_runner(mode="ignored")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        rows = [json.loads(line) for line in
                (out / "results.jsonl").read_text().splitlines()]
        self.assertEqual({row["qualification"] for row in rows}, {"failed"})

    def test_runner_selection_drift_is_a_harness_error(self):
        result, _, lines = self.run_runner(mode="drift")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("selects 0 tests, want 1", result.stderr)
        self.assertEqual(lines, [])

    def test_runner_self_test_passes(self):
        result = subprocess.run([str(self.runner), "--self-test"],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"run-{self.NAME}-cli self-test: OK", result.stdout)

    def test_runner_usage_errors_exit_two(self):
        out = self.work / "out"
        for argv in ([], [str(self.testbin)],
                    [str(self.testbin), str(out), "extra"]):
            with self.subTest(argv=argv):
                result = subprocess.run([str(self.runner), *argv],
                                        capture_output=True, text=True,
                                        timeout=30)
                self.assertEqual(result.returncode, 2, result.stderr)

    @unittest.skipIf(os.geteuid() == 0, "the root gate only binds non-root callers")
    def test_runner_refuses_non_root(self):
        out = self.work / "out"
        result = subprocess.run([str(self.runner), str(self.testbin), str(out)],
                                capture_output=True, text=True,
                                timeout=30)
        self.assertEqual(result.returncode, 77, result.stderr)
        self.assertIn("must run as root", result.stderr)

    def run_inner(self, inner):
        """Run the generated guest script with its root-only commands stubbed."""
        record = '#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$FAKE_LOG"\n'
        self.stub("id", "#!/bin/sh\necho 0\n")
        for name in ("mount", "cp", "chown"):
            self.stub(name, record)
        # /boot is the host's here: answer for the config the guest would install.
        self.stub("grep", '#!/bin/sh\nfor a in "$@"; do\n  case "$a" in /boot/*) '
                          'exit 0;; esac\ndone\nexec /usr/bin/grep "$@"\n')
        # The guest workdir is a fixed /tmp path: keep it inside this test.
        body = inner.read_text(encoding="utf-8")
        workdir = f"T='/tmp/{self.NAME}-work'\n"
        self.assertEqual(body.count(workdir), 1, body)
        guest_work = self.work / "guest-work"
        inner.write_text(body.replace(workdir, f"T='{guest_work}'\n"))
        result = subprocess.run(["sh", str(inner)], capture_output=True, text=True,
                                timeout=60, env=self.fake_env())
        return result, guest_work, self.log.read_text().splitlines()

    def test_guest_runs_the_runner_on_a_guest_tmpfs(self):
        args = self.work / "vng-args"
        if self.DROP_TARGET:
            self.stub("id", '#!/bin/sh\nif [ "$1" = -g ]; then echo 1002; else echo 1001; fi\n')
        result, out = self.run_script("v6.6.157",
                                      extra_env={"FAKE_VNG_ARGS": str(args)})
        self.assertEqual(result.returncode, 0, result.stderr)
        booted = args.read_text()
        self.assertIn("--run v6.6.157 --user root", booted)
        self.assertIn(f"--exec sh {out}/inner.sh", booted)
        result, work, lines = self.run_inner(out / "inner.sh")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("cells-done witness_exit=0", result.stdout)
        release = os.uname().release
        self.assertEqual((out / "uname.txt").read_text().strip(), release)
        setup = ["mount -t tmpfs -o mode=755 tmpfs /boot",
                 f"cp {out}/kernel-config /boot/config-{release}",
                 f"mount -t tmpfs -o mode=700,size=2G tmpfs {work}"]
        # The owned run child drops to the invoker: the workdir is its own
        # before any cell runs.
        if self.DROP_TARGET:
            setup.append(f"chown 1001:1002 {work}")
        self.assertEqual(lines[:len(setup)], setup)
        ran = [line for line in lines if line.startswith("bin ")]
        self.assertEqual(len(ran), len(self.EXPECTED_CELLS))
        sudo = "sudo=1001:1002" if self.DROP_TARGET else (
            f"sudo={os.environ.get('SUDO_UID', '')}:{os.environ.get('SUDO_GID', '')}")
        self.assertTrue(all(line.endswith(sudo) for line in ran), ran)
        self.assertTrue(all(line.startswith(f"tmpdir {work}/") for line in lines
                            if line.startswith("tmpdir ")), lines)
        if not self.DROP_TARGET:
            self.assertFalse([line for line in lines if line.startswith("chown ")])

    def test_all_pass_writes_one_qualified_row_per_cell_and_exits_zero(self):
        result, out = self.run_script("v6.6.157")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(line) for line in
                (out / "cells/results.jsonl").read_text().splitlines()]
        self.assertEqual([row["cell"] for row in rows], self.EXPECTED_CELLS)
        for row in rows:
            self.assertEqual(set(row), {"cell", "pass", "qualification", "detail"})
            self.assertTrue(row["pass"])
            self.assertEqual(row["qualification"], "qualified")
        self.assertTrue((out / "uname.txt").is_file())
        self.assertTrue((out / "vng-console.log").is_file())

    def test_failing_cell_fails_and_exits_one(self):
        result, out = self.run_script("v6.6.157", mode="one-fail")
        self.assertEqual(result.returncode, 1, result.stderr)
        rows = [json.loads(line) for line in
                (out / "cells/results.jsonl").read_text().splitlines()]
        self.assertEqual(len(rows), len(self.EXPECTED_CELLS))
        failed = [row for row in rows if not row["pass"]]
        self.assertEqual([row["cell"] for row in failed], [self.EXPECTED_CELLS[1]])
        self.assertEqual(failed[0]["qualification"], "failed")

    def test_expected_failure_on_the_first_cell(self):
        # Only the witness set declares its first cell intermittent; for
        # module-only the same row is inconsistent, never a pass.
        result, out = self.run_script("v6.6.157", mode="one-intermittent")
        if not self.INTERMITTENT:
            self.assertEqual(result.returncode, 2, result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(line) for line in
                (out / "cells/results.jsonl").read_text().splitlines()]
        landed = [row for row in rows if not row["pass"]]
        self.assertEqual([row["cell"] for row in landed], [self.EXPECTED_CELLS[0]])
        self.assertEqual(landed[0]["qualification"], "expected-failure")

    def test_expected_failure_off_the_intermittent_cell_is_a_harness_error(self):
        result, _ = self.run_script("v6.6.157", mode="intermittent-elsewhere")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_truncated_rows_are_a_harness_error(self):
        result, _ = self.run_script("v6.6.157", mode="truncated")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_missing_results_are_a_harness_error(self):
        result, _ = self.run_script("v6.6.157", mode="no-results")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_exit_zero_with_failed_rows_is_a_harness_error(self):
        result, _ = self.run_script("v6.6.157", mode="rows-fail-exit-zero")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_exit_one_with_passing_rows_is_a_harness_error(self):
        result, _ = self.run_script("v6.6.157", mode="rows-pass-exit-one")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_wrong_guest_kernel_is_a_harness_error(self):
        result, _ = self.run_script("v6.6.157", mode="wrong-kernel")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_unfinished_guest_is_a_harness_error(self):
        result, _ = self.run_script("v6.6.157", mode="no-finish")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_vng_failure_is_a_harness_error(self):
        result, _ = self.run_script("v6.6.157", mode="rc1")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_silent_hang_trips_the_boot_watchdog(self):
        # The zero-byte signature (a vng that prints nothing and writes
        # no marker) must trip VNG_BOOT_TIMEOUT fast with diagnostics,
        # instead of riding the blind 1200s timeout.
        extra = {"VNG_BOOT_TIMEOUT_S": "3"}
        start = time.monotonic()
        result, out = self.run_script("v6.6.157", mode="hang-no-output",
                                      extra_env=extra)
        elapsed = time.monotonic() - start
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("VNG_BOOT_TIMEOUT", result.stderr)
        diag = out / "vng-boot-diag.log"
        self.assertTrue(diag.is_file(), f"diag missing; stderr: {result.stderr}")
        self.assertLess(elapsed, 25, f"watchdog did not trip fast: {elapsed:.1f}s")

    def test_missing_vng_exits_77(self):
        # Only realpath is reachable: the script needs it before the vng
        # check, and no real vng may leak in from the ambient PATH (a guest
        # must never boot here).
        narrow = self.work / "narrowbin"
        narrow.mkdir()
        realpath = shutil.which("realpath")
        self.assertTrue(realpath, "realpath not found")
        (narrow / "realpath").symlink_to(realpath)
        env = dict(os.environ, PATH=str(narrow))
        env[self.TEST_HOOK] = "1"
        out = self.work / "out"
        result = subprocess.run([str(self.script), str(self.testbin), str(out), "v6.6.157"],
                                capture_output=True, text=True, timeout=30,
                                env=env)
        self.assertEqual(result.returncode, 77, result.stderr)

    def test_home_guard_stays_for_real_runs(self):
        scratch = Path(tempfile.mkdtemp(prefix=f"{self.NAME}-cli-guard-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, scratch, True)
        testbin = scratch / self.TESTBIN
        testbin.write_text("#!/bin/sh\nexit 0\n")
        testbin.chmod(0o700)
        env = dict(os.environ)
        env.pop(self.TEST_HOOK, None)
        # Hermetic: the guard runs after the vng prerequisite check,
        # so a stub vng on PATH keeps this green where virtme-ng is
        # absent. The stub never runs: the guard exits first.
        env["PATH"] = str(self.bin) + os.pathsep + env["PATH"]
        result = subprocess.run([str(self.script), str(testbin), str(scratch / "out"),
                                 "v6.6.157"],
                                capture_output=True, text=True, timeout=30,
                                env=env)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("must be under /home", result.stderr)

    def test_usage_errors_exit_two(self):
        out = self.work / "out"
        for argv in ([], [str(self.testbin)],
                    [str(self.testbin), str(out)],
                    [str(self.testbin), str(out), "not-a-kernel"]):
            with self.subTest(argv=argv):
                result = subprocess.run([str(self.script), *argv],
                                        capture_output=True, text=True,
                                        timeout=30)
                self.assertEqual(result.returncode, 2, result.stderr)

    def run_script_with_cache(self, kernel, cache_files, mode="all-pass"):
        """Run the guest script with a stub vng cache holding cache_files.

        cache_files maps relative paths under the cache root to contents;
        the script must stage the booted kernel's config for the guest LTO
        gate (vng guests share the host rootfs, so /boot lacks it)."""
        cache = self.work / "vng-cache"
        for rel, content in cache_files.items():
            target = cache / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        env = dict(os.environ, FAKE_VNG_MODE=mode,
                   FAKE_CELLS_FILE=str(self.cells_file),
                   VNG_BOOT_WATCH_TEST="1")
        env[self.TEST_HOOK] = "1"
        env[self.CACHE_ENV] = str(cache)
        env["PATH"] = str(self.bin) + os.pathsep + env["PATH"]
        out = self.work / "out"
        command = [str(self.script), str(self.testbin), str(out), kernel]
        return subprocess.run(command, capture_output=True, text=True,
                              timeout=120, env=env), out

    def test_guest_gets_booted_kernel_config(self):
        config = "CONFIG_LTO_NONE=y\n"
        result, out = self.run_script_with_cache(
            "v6.18.58",
            {"v6.18.58/amd64/boot/config-6.18.58-061858-generic": config},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        staged = out / "kernel-config"
        self.assertTrue(staged.is_file(),
                        "the harness must stage the booted kernel config")
        self.assertEqual(staged.read_text(encoding="utf-8"), config)

    def test_rc_tag_accepts_the_dotted_triplet_release(self):
        config = "CONFIG_LTO_NONE=y\n"
        result, _ = self.run_script_with_cache(
            "v7.4-rc1",
            {"v7.4-rc1/amd64/boot/config-7.4.0-070400rc1-generic": config},
            mode="rc-triplet",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rc_tag_rejects_another_rc_release(self):
        config = "CONFIG_LTO_NONE=y\n"
        result, _ = self.run_script_with_cache(
            "v7.4-rc1",
            {"v7.4-rc1/amd64/boot/config-7.4.0-070400rc1-generic": config},
            mode="rc-mismatch",
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("expected v7.4-rc1", result.stderr)

    def test_final_tag_without_patch_accepts_its_triplet_only(self):
        config = "CONFIG_LTO_NONE=y\n"
        cache = {"v7.4/amd64/boot/config-7.4.0-070400-generic": config}
        result, _ = self.run_script_with_cache(
            "v7.4", cache, mode="final-triplet")
        self.assertEqual(result.returncode, 0, result.stderr)
        result, _ = self.run_script_with_cache(
            "v7.4", cache, mode="rc-triplet")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("expected v7.4", result.stderr)

    def test_partial_release_tags_stay_rejected(self):
        out = self.work / "out"
        for tag in ("v7", "7.4-rc1", "v7.4-rc"):
            with self.subTest(tag=tag):
                result = subprocess.run(
                    [str(self.script), str(self.testbin), str(out), tag],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("use an explicit stock kernel release",
                              result.stderr)

    def test_missing_kernel_config_is_a_harness_error(self):
        result, _ = self.run_script_with_cache("v6.18.58", {})
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("kernel config", result.stderr)

