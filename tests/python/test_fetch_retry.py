#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Behavioral tests for scripts/fetch-retry.sh, the one bounded-retry
helper for every network fetch in the release path.

The suite sources the real library in POSIX sh (dash: the strictest
shell it runs under) with stub fetch commands on PATH, and asserts
exact attempt counts, backoff invocations, typed refusals and usage
rejections. Stub sleeps are recorded, never waited, so timing
assertions are exact invocation counts, never wall-clock races; only
the per-attempt timeout cases use real short sleeps. Shell-level
mutants at the bottom prove each assertion kills its breakage.
"""
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
# Overridable so the mutant tests below can point the suite at a
# deliberately broken copy of the library.
LIB = Path(os.environ.get("FETCH_RETRY_LIB", ROOT / "scripts/fetch-retry.sh"))

STUB_SLEEP = """#!/bin/sh
# Record the requested backoff; never actually wait (fast, exact).
printf '%s\\n' "$1" >> "$SLEEP_LOG"
"""

STUB_FLAKY = """#!/bin/sh
# Fail the first $FLAKY_FAIL_COUNT calls, then succeed; log each call.
n=$(cat "$FLAKY_COUNT_FILE")
n=$((n + 1))
printf '%s' "$n" > "$FLAKY_COUNT_FILE"
printf 'call %s\\n' "$n" >> "$FLAKY_CALLS"
if [ "$n" -le "$FLAKY_FAIL_COUNT" ]; then exit 1; fi
exit 0
"""

STUB_FAILER = """#!/bin/sh
# Always fail with $FAIL_CODE; log each call with its argv.
printf 'call %s\\n' "$*" >> "$FLAKY_CALLS"
exit "${FAIL_CODE:-1}"
"""

STUB_HANGER = """#!/bin/sh
# Sleep for real (absolute sleep: the stub shadow must not catch it).
printf 'call\\n' >> "$FLAKY_CALLS"
exec /bin/sleep "$HANG_SECS"
"""

STUB_OK = """#!/bin/sh
printf 'call\\n' >> "$FLAKY_CALLS"
exit 0
"""


class FetchRetryBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(LIB.is_file(), "fetch-retry.sh is missing")
        self.work = Path(tempfile.mkdtemp(prefix="fetch-retry-"))
        self.bindir = self.work / "bin"
        self.bindir.mkdir()
        for name, body in (("sleep", STUB_SLEEP), ("flaky", STUB_FLAKY),
                           ("failer", STUB_FAILER), ("hanger", STUB_HANGER),
                           ("ok", STUB_OK), ("apt-get", STUB_FAILER),
                           ("curl", STUB_FAILER)):
            path = self.bindir / name
            path.write_text(body)
            os.chmod(path, 0o755)
        self.calls = self.work / "calls.log"
        self.sleeps = self.work / "sleeps.log"
        self.count = self.work / "count"
        self.calls.write_text("")
        self.sleeps.write_text("")
        self.count.write_text("0")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def run_case(self, argv, *, extra_env=None, lib=None, shell="/bin/sh"):
        """Run retry_fetch with argv under stub PATH; return proc + logs."""
        driver = self.work / "driver.sh"
        driver.write_text(
            "#!/bin/sh\nset -eu\n. " + shlex.quote(str(lib or LIB)) + "\n"
            + "retry_fetch " + " ".join(shlex.quote(a) for a in argv) + "\n")
        env = {"PATH": f"{self.bindir}:/usr/bin:/bin",
               "FLAKY_CALLS": str(self.calls),
               "SLEEP_LOG": str(self.sleeps),
               "FLAKY_COUNT_FILE": str(self.count),
               "FLAKY_FAIL_COUNT": "0",
               "FAIL_CODE": "1",
               "HANG_SECS": "30"}
        env.update(extra_env or {})
        proc = subprocess.run(
            [shell, "-eu", str(driver)], capture_output=True, text=True,
            env=env, cwd=self.work, timeout=60)
        calls = self.calls.read_text().splitlines()
        sleeps = self.sleeps.read_text().split()
        self.count.write_text("0")
        self.calls.write_text("")
        self.sleeps.write_text("")
        return proc, calls, sleeps

    def test_pass_first_try_is_silent(self):
        proc, calls, sleeps = self.run_case(
            ["unit:pass", "3", "30", "300", "--", "ok"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(proc.stdout, "")
        self.assertEqual(proc.stderr, "")

    def test_n_minus_1_failures_then_success(self):
        proc, calls, sleeps = self.run_case(
            ["unit:flaky", "3", "30", "300", "--", "flaky"],
            extra_env={"FLAKY_FAIL_COUNT": "2"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, ["30", "30"])
        self.assertEqual(
            proc.stderr.splitlines(),
            ["fetch retry: stage unit:flaky attempt 1 of 3 failed "
             "(exit 1); sleeping 30",
             "fetch retry: stage unit:flaky attempt 2 of 3 failed "
             "(exit 1); sleeping 30"])

    def test_always_fail_refuses_with_stage_and_last_code(self):
        proc, calls, sleeps = self.run_case(
            ["unit:doomed", "3", "30", "300", "--", "failer"],
            extra_env={"FAIL_CODE": "7"})
        self.assertEqual(proc.returncode, 7, proc.stderr)
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, ["30", "30"])
        self.assertEqual(
            proc.stderr.splitlines()[-1],
            "fetch refused: stage unit:doomed (3 attempts, last exit 7)")
        self.assertEqual(len(proc.stderr.splitlines()), 3)

    def test_single_attempt_never_sleeps(self):
        proc, calls, sleeps = self.run_case(
            ["unit:single", "1", "0", "300", "--", "failer"])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(
            proc.stderr.splitlines(),
            ["fetch refused: stage unit:single (1 attempts, last exit 1)"])

    def test_apt_cap_single_attempt_keeps_native_flags(self):
        # The production apt shape: attempts=1 (apt's own
        # Acquire::Retries recovers), the native flags reach the
        # tool verbatim, and a failure is one call plus the typed
        # refusal -- never an outer retry on top of native recovery.
        proc, calls, sleeps = self.run_case(
            ["unit:apt-cap", "1", "0", "600", "--", "apt-get",
             "-o", "Acquire::Retries=5", "-o", "Acquire::http::Timeout=300",
             "-o", "Acquire::https::Timeout=300",
             "install", "-qy", "pkg"],
            extra_env={"FAIL_CODE": "100"})
        self.assertEqual(proc.returncode, 100, proc.stderr)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sleeps, [])
        self.assertIn("Acquire::Retries=5", calls[0])
        self.assertIn("Acquire::https::Timeout=300", calls[0])
        self.assertEqual(
            proc.stderr.splitlines(),
            ["fetch refused: stage unit:apt-cap (1 attempts, last exit 100)"])

    def test_curl_cap_single_attempt_keeps_native_flags(self):
        # The production curl shape: attempts=1 (curl's own
        # --retry/--max-time/--retry-max-time recovers), the native
        # flags reach the tool verbatim, and a failure is one call
        # plus the typed refusal.
        proc, calls, sleeps = self.run_case(
            ["unit:curl-cap", "1", "0", "660", "--", "curl",
             "-fsSL", "--retry", "3", "--max-time", "300",
             "--retry-max-time", "600", "-o", "/tmp/x",
             "https://example.invalid/x"],
            extra_env={"FAIL_CODE": "28"})
        self.assertEqual(proc.returncode, 28, proc.stderr)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sleeps, [])
        self.assertIn("--retry-max-time 600", calls[0])
        self.assertIn("https://example.invalid/x", calls[0])
        self.assertEqual(
            proc.stderr.splitlines(),
            ["fetch refused: stage unit:curl-cap (1 attempts, last exit 28)"])

    def test_single_attempt_timeout_is_the_total_backstop(self):
        # Attempts=1 still bounds the one call: a hung curl-shaped
        # fetch ends as a timeout refusal, not a hung job.
        version = subprocess.run(
            ["timeout", "--version"], capture_output=True, text=True,
            timeout=60)
        self.assertIn(
            "coreutils", version.stdout,
            "per-attempt timeout expiry must be coreutils (exit 124)")
        proc, calls, sleeps = self.run_case(
            ["unit:curl-hung", "1", "0", "1", "--", "hanger"],
            extra_env={"HANG_SECS": "30"})
        self.assertEqual(proc.returncode, 124, proc.stderr)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(
            proc.stderr.splitlines(),
            ["fetch refused: stage unit:curl-hung "
             "(1 attempts, last exit 124)"])

    def test_hung_attempt_times_out_and_retries(self):
        version = subprocess.run(
            ["timeout", "--version"], capture_output=True, text=True,
            timeout=60)
        self.assertIn(
            "coreutils", version.stdout,
            "per-attempt timeout expiry must be coreutils (exit 124)")
        proc, calls, sleeps = self.run_case(
            ["unit:hung", "2", "5", "1", "--", "hanger"],
            extra_env={"HANG_SECS": "30"})
        # Coreutils reports a timeout as 124; the refusal carries it.
        self.assertEqual(proc.returncode, 124, proc.stderr)
        self.assertEqual(len(calls), 2)
        self.assertEqual(sleeps, ["5"])
        self.assertIn("last exit 124", proc.stderr.splitlines()[-1])

    def test_zero_timeout_disables_the_per_attempt_bound(self):
        proc, calls, sleeps = self.run_case(
            ["unit:unbounded", "2", "0", "0", "--", "ok"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(calls), 1)
        proc, calls, _ = self.run_case(
            ["unit:unbounded-fail", "2", "0", "0", "--", "failer"])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(len(calls), 2)

    def test_usage_errors_refuse_without_executing(self):
        for argv in (
                ["only-stage"],
                ["unit:x", "3", "30", "300", "ok"],
                ["", "3", "30", "300", "--", "ok"],
                ["has space", "3", "30", "300", "--", "ok"],
                ["unit:x", "0", "30", "300", "--", "ok"],
                ["unit:x", "17", "30", "300", "--", "ok"],
                ["unit:x", "abc", "30", "300", "--", "ok"],
                ["unit:x", "3", "-1", "300", "--", "ok"],
                ["unit:x", "3", "30", "nope", "--", "ok"],
                ["unit:x", "3", "30", "99999", "--", "ok"]):
            with self.subTest(argv=argv):
                proc, calls, sleeps = self.run_case(argv)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(calls, [])
                self.assertEqual(sleeps, [])
                self.assertIn("retry_fetch usage error",
                              proc.stderr.splitlines()[0])

    def test_function_registers_without_shadowing(self):
        script = ("set -eu\n. " + shlex.quote(str(LIB)) + "\n"
                  "command -v retry_fetch\n"
                  "type -t retry_fetch\n"
                  "declare -F retry_fetch\n")
        proc = subprocess.run(
            ["bash", "-eu", "-c", script], capture_output=True, text=True,
            env={"PATH": "/usr/bin:/bin"}, cwd=self.work, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(),
                         ["retry_fetch", "function", "retry_fetch"])

    def test_sourcing_twice_is_idempotent(self):
        driver = self.work / "twice.sh"
        driver.write_text(
            "#!/bin/sh\nset -eu\n. " + shlex.quote(str(LIB)) + "\n"
            ". " + shlex.quote(str(LIB)) + "\n"
            'retry_fetch unit:twice 1 0 5 -- ok\n')
        env = {"PATH": f"{self.bindir}:/usr/bin:/bin",
               "FLAKY_CALLS": str(self.calls)}
        proc = subprocess.run(
            ["/bin/sh", "-eu", str(driver)], capture_output=True, text=True,
            env=env, cwd=self.work, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_missing_timeout_prereq_fails_source_loudly(self):
        driver = self.work / "notimeout.sh"
        driver.write_text(
            "#!/bin/sh\nset -eu\n. " + shlex.quote(str(LIB)) + "\n")
        proc = subprocess.run(
            ["/bin/sh", "-eu", str(driver)], capture_output=True, text=True,
            env={"PATH": str(self.bindir)}, cwd=self.work, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("timeout(1) missing", proc.stderr)

    def test_library_uses_only_prefixed_state_and_posix_shell(self):
        text = LIB.read_text()
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for token in ("local ", "[[", "function ", "&>",
                          "select ", "coproc ", "declare ", "typeset "):
                self.assertNotIn(
                    token, line,
                    f"bashism {token!r} on lib line {lineno}")
            self.assertIsNone(
                re.search(r"(?<!\$)\(\(", line),
                f"arithmetic command on lib line {lineno} "
                "(use $(( )) expansion)")
        for lineno, line in enumerate(text.splitlines(), 1):
            match = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=",
                             line.split("#", 1)[0])
            if match:
                self.assertTrue(
                    match.group(1).startswith("retry_fetch_"),
                    f"unprefixed assignment on lib line {lineno}: {line!r}")


class FetchRetryMutantTests(unittest.TestCase):
    """Each mutant breaks the library one way; the named behavioral
    test must fail on it. Mutants run as subprocesses against mutant
    library copies so a mutant can never poison this process."""

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="fetch-retry-mutant-"))

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def assert_killed(self, label, old, new, target, count=1):
        source = LIB.read_text()
        self.assertEqual(
            source.count(old), count,
            f"mutant anchor drifted for {label}")
        mutant = self.work / "fetch-retry.sh"
        mutant.write_text(source.replace(old, new, 1))
        env = {**os.environ, "FETCH_RETRY_LIB": str(mutant)}
        proc = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()),
             f"FetchRetryBehaviorTests.{target}"],
            capture_output=True, text=True, env=env, cwd=self.work,
            timeout=120)
        self.assertNotEqual(
            proc.returncode, 0,
            f"mutant survived: {label}\n{proc.stdout}\n{proc.stderr}")

    def test_mutant_bound_ignored(self):
        self.assert_killed(
            "attempt bound ignored",
            'while [ "$retry_fetch_attempt" -le "$retry_fetch_attempts" ]; do',
            'while [ "$retry_fetch_attempt" -le 1 ]; do',
            "test_n_minus_1_failures_then_success")

    def test_mutant_attempts_ignored(self):
        self.assert_killed(
            "attempts ignored, always three",
            'while [ "$retry_fetch_attempt" -le "$retry_fetch_attempts" ]; do',
            'while [ "$retry_fetch_attempt" -le 3 ]; do',
            "test_apt_cap_single_attempt_keeps_native_flags")

    def test_mutant_backoff_dropped(self):
        self.assert_killed(
            "backoff dropped",
            '            sleep "$retry_fetch_sleep"\n',
            "",
            "test_n_minus_1_failures_then_success")

    def test_mutant_refusal_dropped(self):
        self.assert_killed(
            "refusal dropped",
            "    printf 'fetch refused: stage %s (%s attempts, last exit %s)\\n' \\\n"
            '        "$retry_fetch_stage" "$retry_fetch_attempts" "$retry_fetch_rc" >&2\n',
            "",
            "test_always_fail_refuses_with_stage_and_last_code")

    def test_mutant_stage_misreported(self):
        self.assert_killed(
            "stage misreported",
            "    printf 'fetch refused: stage %s (%s attempts, last exit %s)\\n' \\\n"
            '        "$retry_fetch_stage" "$retry_fetch_attempts" "$retry_fetch_rc" >&2\n',
            "    printf 'fetch refused: stage WRONG (%s attempts, last exit %s)\\n' \\\n"
            '        "$retry_fetch_attempts" "$retry_fetch_rc" >&2\n',
            "test_always_fail_refuses_with_stage_and_last_code")

    def test_mutant_timeout_dropped(self):
        self.assert_killed(
            "per-attempt timeout dropped",
            '            if timeout -s TERM -k 30 "$retry_fetch_timeout" "$@"; then',
            '            if "$@"; then',
            "test_hung_attempt_times_out_and_retries")

    def test_mutant_usage_validation_dropped(self):
        self.assert_killed(
            "argc guard dropped",
            '    if [ "$#" -lt 6 ] || [ "$5" != "--" ]; then\n'
            '        echo "retry_fetch usage error: want retry_fetch STAGE ATTEMPTS SLEEP TIMEOUT -- CMD... (got $# words)" >&2\n'
            "        return 2\n"
            "    fi\n",
            "",
            "test_usage_errors_refuse_without_executing")


if __name__ == "__main__":
    unittest.main()
