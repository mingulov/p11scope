#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CI privacy boundary: lane steps run wrapped, uploads are summaries.

Every CI step that can see capture/trace/evidence bytes in the canary
workflows runs through scripts/ci/run-private.sh, which hides the
command's stdio in an unuploaded runner-local file and prints/uploads
only the constant summary from _canary_emit. Upload steps in those jobs
carry only emitter-written summaries or explicitly audited non-log
artifacts (binaries, digests, verdicts, counts). Setup steps that read
no artifacts stay unwrapped so build failures keep triageable output;
the test verifies they name no lane script.

The workflow parse below is indentation-structural on purpose (no YAML
dependency on the runner): each listed job pins its parsed run-step
count, so a silently misparsed job fails instead of passing vacuously.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
sys.path.insert(0, str(ROOT / "scripts"))
sys.dont_write_bytecode = True
from _loader import load_path

privacy = load_path(ROOT / "tests/python/test_capture_privacy_redaction.py",
                    "boundary_privacy")
canary_checker = load_path(ROOT / "scripts/check-canary-evidence.py",
                           "boundary_canary")
import _canary_emit as emit

FIXED_FAILURE = "privacy canary failed: 1 hits in 1 files; diagnostics withheld"
FIXED_STEP_FAILURE = "step failed; output withheld"
FIXED_STEP_PASS = "step passed; output withheld"
FIXED_PASS = "privacy canary passed"

# Jobs containing lane steps (workflows that run build-release.sh,
# verify-canaries.sh or verify-attach-e2e.sh on real captures).
_CANARY_JOBS = {
    "upgrade-cells.yml": ("package-v072",),
    "package-preview.yml": ("package",),
    "ci.yml": ("scripts", "privileged-e2e", "release-preview"),
}

# Lane scripts whose (non-self-test) invocation in a run step proves the
# step can see capture bytes and must run wrapped. Matching is by command
# position (first token modulo sudo/env/python/sh prefixes, per &&/||/|/;
# segment), so prose mentions in heredocs, echoes and comments do not flag.
_LANE_STRINGS = (
    "build-release.sh",
    "verify-canaries.sh",
    "verify-attach-e2e.sh",
    "qualify-e16-surfaces",
    "check-capture-evidence",
    "check-canary-evidence",
    "dump-owned-bpf-maps",
    "capture-stopped-canary",
    "system-scope-measure",
    "assemble-system-scope-matrix",
    "qualify-task-storage-canary",
)

_PREFIX_TOKENS = {"sudo", "env", "exec", "sh", "bash", "python3", "-I", "-n"}
_ASSIGNMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")
_SEGMENT_RE = re.compile(r"&&|\|\||[|;]")


def _invokes_lane(line):
    """True when a lane script is invoked (not merely mentioned)."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return False
    for segment in _SEGMENT_RE.split(line):
        if "--self-test" in segment:
            continue
        tokens = segment.strip().split()
        while tokens and (tokens[0] in _PREFIX_TOKENS
                          or _ASSIGNMENT_RE.fullmatch(tokens[0])):
            tokens.pop(0)
        if not tokens:
            continue
        command = tokens[0].strip("\"'")
        if any(command == string or command.endswith("/" + string)
               for string in _LANE_STRINGS):
            return True
    return False

# (workflow, job, step name) reading evidence without naming a lane.
_WRAPPED_STEPS = {
    ("ci.yml", "privileged-e2e", "Validate four required capture records"),
    ("ci.yml", "release-preview", "Release receipt summary"),
    ("ci.yml", "release-preview", "Assemble public release candidate"),
}

_WRAPPER_RE = re.compile(
    r"^scripts/ci/run-private\.sh (--canary )?(\S+) -- (\S.*)$")
_SHELL_OPS = re.compile(r"[|>&;]|`|\$\(")

# Summary files the emitter writes (normalized: $RUNNER_TEMP and the
# ${{ runner.temp }} context spell the same directory).
_SUMMARY_PATHS = {
    "${{ runner.temp }}/release-evidence/receipt/canary.summary",
    "/var/tmp/p11scope-ws-tmp/system-cells.summary",
    "/var/tmp/p11scope-ws-tmp/system-records.summary",
}

# Non-log uploads with audited content (binaries, digests, verdicts,
# counts). Nothing here may end in .log or name a log/tail file.
_AUDITED_UPLOADS = {
    # Release binaries, digests and notices; built outputs, no logs.
    "${{ runner.temp }}/release-evidence/public/": "package binaries",
    "${{ runner.temp }}/release-evidence/public-p0/": "package binaries",
    "${{ runner.temp }}/release-evidence/${{ matrix.public }}/":
        "package binaries",
    "${{ runner.temp }}/sbom-observer-container-preview.spdx.json": "SBOM",
    # E2E verdicts: capabilities, doctor labels, and the typed public
    # matrix (schema-checked verdicts/counts/codes; the full matrix.json
    # and cell summary.txt stay runner-local).
    "/var/tmp/p11scope-ws-tmp/hosted-capabilities.txt": "capabilities",
    "/var/tmp/p11scope-ws-tmp/hosted-context/doctor.txt": "doctor labels",
    "/var/tmp/p11scope-ws-tmp/hosted-context/doctor-status.txt":
        "doctor labels",
    "/var/tmp/p11scope-ws-tmp/hosted-system-e2e/public-matrix.json":
        "typed verdicts and counts",
}


def _normalize(path):
    return path.replace("$RUNNER_TEMP", "${{ runner.temp }}").strip()


def _parse_workflow_text(text):
    """Map job -> (run steps, upload paths) for workflow text.

    A run step is (step_name_or_None, body_text). Upload paths come from
    every actions/upload-artifact step's path key (scalar or block).
    Only the listed jobs' shapes below are trusted; anything else is
    returned best-effort and ignored by the tests.
    """
    lines = text.splitlines()
    jobs, job = {}, None
    i = 0
    while i < len(lines):
        top = re.match(r"^  ([A-Za-z0-9][A-Za-z0-9_-]*):\s*$", lines[i])
        if top:
            job = top.group(1)
            jobs.setdefault(job, {"run": [], "uploads": []})
            i += 1
            continue
        step = re.match(r"^      - (\S.*)$", lines[i])
        if step and job is not None:
            step_name, body, uses = None, None, None
            first = step.group(1)
            j = i
            first_key = re.match(r"^(\S+?):\s*(.*)$", first)
            pending = [(first_key.group(1), first_key.group(2), i)] \
                if first_key else []
            j = i + 1
            while j < len(lines) and (
                    lines[j].startswith(" " * 8) or not lines[j].strip()):
                if lines[j].strip():
                    key = re.match(r"^        (\S+?):\s*(.*)$", lines[j])
                    if key:
                        pending.append((key.group(1), key.group(2), j))
                j += 1
            k = j
            for key, value, at in pending:
                if key == "name":
                    step_name = value.strip()
                elif key == "uses":
                    uses = value.strip()
                elif key == "run":
                    if value.strip() == "|":
                        chunk, m = [], at + 1
                        while m < len(lines) and (
                                lines[m].startswith(" " * 10)
                                or not lines[m].strip()):
                            chunk.append(lines[m][10:]
                                         if lines[m].startswith(" " * 10)
                                         else "")
                            m += 1
                        body = "\n".join(chunk).strip("\n")
                        k = max(k, m)
                    else:
                        body = value.strip()
                elif key == "with" and uses is not None \
                        and "upload-artifact" in uses:
                    m = at + 1
                    while m < len(lines) and (
                            lines[m].startswith(" " * 10)
                            or not lines[m].strip()):
                        path = re.match(r"^ *path:\s*(.*)$", lines[m])
                        if path:
                            item = path.group(1).strip()
                            if item == "|":
                                n = m + 1
                                while n < len(lines) and (
                                        lines[n].startswith(" " * 12)
                                        or not lines[n].strip()):
                                    if lines[n].strip():
                                        jobs[job]["uploads"].append(
                                            lines[n].strip())
                                    n += 1
                            elif item:
                                jobs[job]["uploads"].append(item)
                        m += 1
                    k = max(k, m)
            if body is not None:
                jobs[job]["run"].append((step_name, body))
            i = k
            continue
        i += 1
    return jobs


def _parse_workflow(name):
    return _parse_workflow_text((WORKFLOWS / name).read_text())


# Pinned parser output per listed job: exact run-step count, exact
# named-step set, exact normalized upload set. A workflow edit that
# adds, drops or renames a step updates these pins in the same patch;
# a silently misparsed job (dropped steps, lost uploads) fails here
# instead of passing the boundary checks vacuously.
_PINNED_RUN_COUNTS = {
    ("upgrade-cells.yml", "package-v072"): 13,
    ("package-preview.yml", "package"): 13,
    ("ci.yml", "scripts"): 99,
    ("ci.yml", "privileged-e2e"): 13,
    ("ci.yml", "release-preview"): 23,
}
_PINNED_NAMED_STEPS = {
    ("upgrade-cells.yml", "package-v072"): frozenset({
        "Verify package checkout",
        "Install packaged bpftool",
        "Reconstruct pinned dependency sources",
        "Download verified package tools",
        "Build and assemble the official release package",
        "Retain package digest list",
    }),
    ("package-preview.yml", "package"): frozenset({
        "Verify package checkout",
        "Install build packages",
        "Install clang-18 from the pinned Ubuntu snapshot",
        "Install packaged bpftool",
        "Reconstruct pinned dependency sources",
        "Download verified package tools",
        "Build and assemble public package",
    }),
    ("ci.yml", "scripts"): frozenset({
        "Cache keys",
        "Install packaged bpftool",
        "Reconstruct pinned dependency sources",
        "tests/python suites (help-drift, schema, residual gates, "
        "every standalone suite)",
    }),
    ("ci.yml", "privileged-e2e"): frozenset({
        "Prepare owned hosted test storage",
        "Check hosted capture prerequisites",
        "Reconstruct pinned dependency sources",
        "Build observer and discovery helper",
        "Run four gated system-scope cells",
        "Validate four required capture records",
        "Collect bounded capture context",
    }),
    ("ci.yml", "release-preview"): frozenset({
        "Install packaged bpftool",
        "Reconstruct pinned dependency sources",
        "Download verified release tools",
        "Release receipt summary",
        "Assemble public release candidate",
        "Validate Kubernetes and Knative manifests",
    }),
}
_PINNED_UPLOADS = {
    ("upgrade-cells.yml", "package-v072"): frozenset({
        "${{ runner.temp }}/release-evidence/receipt/canary.summary",
        "${{ runner.temp }}/release-evidence/public/",
    }),
    ("package-preview.yml", "package"): frozenset({
        "${{ runner.temp }}/release-evidence/${{ matrix.public }}/",
    }),
    ("ci.yml", "scripts"): frozenset(),
    ("ci.yml", "privileged-e2e"): frozenset({
        "/var/tmp/p11scope-ws-tmp/system-cells.summary",
        "/var/tmp/p11scope-ws-tmp/system-records.summary",
        "/var/tmp/p11scope-ws-tmp/hosted-capabilities.txt",
        "/var/tmp/p11scope-ws-tmp/hosted-context/doctor.txt",
        "/var/tmp/p11scope-ws-tmp/hosted-context/doctor-status.txt",
        "/var/tmp/p11scope-ws-tmp/hosted-system-e2e/public-matrix.json",
    }),
    ("ci.yml", "release-preview"): frozenset({
        "${{ runner.temp }}/release-evidence/public/",
        "${{ runner.temp }}/release-evidence/public-p0/",
        "${{ runner.temp }}/sbom-observer-container-preview.spdx.json",
    }),
}


def _assert_job_pins(testcase, parsed, workflow, job):
    testcase.assertEqual(
        len(parsed["run"]), _PINNED_RUN_COUNTS[(workflow, job)],
        f"{workflow} {job}: parsed run-step count drifted")
    named = frozenset(name for name, _ in parsed["run"] if name)
    testcase.assertEqual(
        named, _PINNED_NAMED_STEPS[(workflow, job)],
        f"{workflow} {job}: parsed named steps drifted")
    testcase.assertEqual(
        frozenset(_normalize(path) for path in parsed["uploads"]),
        _PINNED_UPLOADS[(workflow, job)],
        f"{workflow} {job}: parsed upload set drifted")


class BoundaryTests(unittest.TestCase):
    maxDiff = 8192

    def test_parsed_counts_match_pins(self):
        for workflow, wanted_jobs in _CANARY_JOBS.items():
            jobs = _parse_workflow(workflow)
            for job in wanted_jobs:
                with self.subTest(workflow=workflow, job=job):
                    self.assertIn(job, jobs)
                    _assert_job_pins(self, jobs[job], workflow, job)

    def test_dropped_step_parse_breaks_pins(self):
        # The pins are sensitive: a step the indentation parser drops
        # (de-indented marker) and an upload line lost from a path
        # block both fail the pin assertions instead of passing
        # vacuously over a truncated parse.
        text = (WORKFLOWS / "ci.yml").read_text()
        marker = "      - name: Run four gated system-scope cells\n"
        self.assertEqual(text.count(marker), 1)
        dropped = _parse_workflow_text(
            text.replace(marker, " " + marker))["privileged-e2e"]
        self.assertEqual(len(dropped["run"]),
                         _PINNED_RUN_COUNTS[("ci.yml", "privileged-e2e")] - 1)
        with self.assertRaises(AssertionError):
            _assert_job_pins(self, dropped, "ci.yml", "privileged-e2e")
        upload_line = ("            /var/tmp/p11scope-ws-tmp/hosted-system-e2e/"
                       "public-matrix.json\n")
        self.assertEqual(text.count(upload_line), 1)
        lost = _parse_workflow_text(
            text.replace(upload_line, ""))["privileged-e2e"]
        self.assertEqual(len(lost["uploads"]),
                         len(_PINNED_UPLOADS[("ci.yml", "privileged-e2e")]) - 1)
        with self.assertRaises(AssertionError):
            _assert_job_pins(self, lost, "ci.yml", "privileged-e2e")

    def test_wrapped_steps_are_single_wrapper_calls(self):
        for workflow, wanted_jobs in _CANARY_JOBS.items():
            jobs = _parse_workflow(workflow)
            for job in wanted_jobs:
                with self.subTest(workflow=workflow, job=job):
                    self.assertIn(job, jobs)
                    self.assertTrue(jobs[job]["run"],
                                    "no run steps parsed at all")
                    for step_name, body in jobs[job]["run"]:
                        needs_wrap = (
                            body.strip().startswith(
                                "scripts/ci/run-private.sh ")
                            or (workflow, job, step_name) in _WRAPPED_STEPS
                            or any(_invokes_lane(line)
                                   for line in body.splitlines()))
                        if not needs_wrap:
                            continue
                        self.assertNotIn(
                            "\n", body.strip(),
                            f"{workflow} {job} {step_name!r}: wrapped "
                            "steps must be a single wrapper invocation")
                        match = _WRAPPER_RE.match(body.strip())
                        self.assertIsNotNone(
                            match, f"{workflow} {job} {step_name!r}: "
                            "must start with scripts/ci/run-private.sh "
                            "SUMMARY -- COMMAND")
                        self.assertIsNone(
                            _SHELL_OPS.search(body),
                            f"{workflow} {job} {step_name!r}: shell "
                            "operators would run outside the wrapper")

    def test_upload_paths_are_summaries_or_audited(self):
        allowed = set(_SUMMARY_PATHS) | set(_AUDITED_UPLOADS)
        for path in allowed:
            self.assertFalse(
                path.endswith(".log") or "stderr" in path
                or "stdout" in path or "workload.log" in path,
                f"audited upload {path} names log bytes")
        for workflow, wanted_jobs in _CANARY_JOBS.items():
            jobs = _parse_workflow(workflow)
            for job in wanted_jobs:
                with self.subTest(workflow=workflow, job=job):
                    for path in jobs[job]["uploads"]:
                        self.assertIn(
                            _normalize(path), allowed,
                            f"{workflow} {job}: upload path {path!r} is "
                            "not an emitter summary or an audited artifact")

    def test_wrapped_summaries_are_uploaded_or_console(self):
        # Every summary a wrapped step writes must either be uploaded by
        # its job or be console-only by explicit listing (archive-log
        # jobs republish the console, which carries the same line).
        console_only = {
            "$RUNNER_TEMP/attach-full.summary",
            "$RUNNER_TEMP/receipt-summary.summary",
            "$RUNNER_TEMP/assemble-release.summary",
            "$RUNNER_TEMP/release-evidence/receipt/canary.summary",
            "$RUNNER_TEMP/release-evidence/receipt-p0/canary.summary",
        }
        for workflow, wanted_jobs in _CANARY_JOBS.items():
            jobs = _parse_workflow(workflow)
            for job in wanted_jobs:
                with self.subTest(workflow=workflow, job=job):
                    uploads = {_normalize(p) for p in jobs[job]["uploads"]}
                    for step_name, body in jobs[job]["run"]:
                        match = _WRAPPER_RE.match(body.strip())
                        if not match:
                            continue
                        summary = _normalize(match.group(2))
                        self.assertTrue(
                            summary in uploads
                            or match.group(2) in console_only,
                            f"{workflow} {job} {step_name!r}: summary "
                            f"{match.group(2)} is neither uploaded nor "
                            "listed console-only")

    def test_no_wrapped_step_claims_canary(self):
        # Every wrapped lane step is a non-canary (or mixed) command:
        # cell drivers, record validators, release builds that run the
        # canary gate among other stages. The wrapper sees only the
        # exit code, so a mixed step cannot attribute a failure to the
        # canary stage and must use the step failure line. Only a step
        # wrapping a pure canary checker may pass --canary; adding one
        # updates this pin with the wrapped checker command.
        claimed = []
        for workflow, wanted_jobs in _CANARY_JOBS.items():
            jobs = _parse_workflow(workflow)
            for job in wanted_jobs:
                for step_name, body in jobs[job]["run"]:
                    match = _WRAPPER_RE.match(body.strip())
                    if match and match.group(1):
                        claimed.append((workflow, job, step_name))
        self.assertEqual(claimed, [])


class WrapperTests(unittest.TestCase):
    maxDiff = 4096

    def _run_wrapped(self, argv, directory, canary=False):
        summary = directory / "step.summary"
        env = dict(os.environ, RUNNER_TEMP=str(directory))
        wrapper = [str(ROOT / "scripts/ci/run-private.sh")]
        if canary:
            wrapper.append("--canary")
        result = subprocess.run(
            [*wrapper, str(summary), "--", *argv],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            cwd=ROOT)
        logs = sorted((directory / "run-private").glob("step-*.log"))
        self.assertEqual(len(logs), 1)
        return result, summary.read_bytes(), logs[0].read_bytes()

    def _schema_plant(self, directory, pin):
        output = directory / "evil.output"
        output.write_text(json.dumps(
            {"schema": "WRONG-" + pin.decode("ascii"),
             "lane": "x", "evidence": {}}))
        return [sys.executable, "-I",
                str(ROOT / "scripts/check-capture-evidence.py"),
                "canary", "default-safe-profile", str(output), "64"]

    def test_wrapper_hides_failing_checker_output(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                self._schema_plant(directory, pin), directory,
                canary=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, (FIXED_FAILURE + "\n").encode())
        self.assertEqual(summary, (FIXED_FAILURE + "\n").encode())
        self.assertNotIn(pin, result.stdout + result.stderr + summary)

    def test_wrapper_hides_failing_step_output_without_canary_counts(self):
        # Twin: a non-canary wrapped failure withholds its output
        # without claiming canary hits; the canary shape above keeps
        # its counts. Same plant, same hidden log, different line.
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                self._schema_plant(directory, pin), directory)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr,
                         (FIXED_STEP_FAILURE + "\n").encode())
        self.assertEqual(summary, (FIXED_STEP_FAILURE + "\n").encode())
        self.assertNotIn(b"canary", result.stdout + result.stderr + summary)
        self.assertNotIn(pin, result.stdout + result.stderr + summary)

    def test_wrapper_hides_crashing_checker_output(self):
        # The unguarded mutant traceback carries the plant; the boundary
        # keeps it in the private log and publishes only the constant.
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            output = directory / "evil.output"
            output.write_text(json.dumps(
                {"schema": "WRONG-" + pin.decode("ascii"),
                 "lane": "x", "evidence": {}}))
            code, _, _ = privacy.run_mutant_cli(
                "scripts/check-capture-evidence.py",
                ["canary", "default-safe-profile", str(output), "64"],
                directory, "crash-plant")
            self.assertNotEqual(code, 0)
            mutant = directory / "crash-plant-mutant" / \
                "check-capture-evidence.py"
            result, summary, logged = self._run_wrapped(
                [sys.executable, "-I", str(mutant),
                 "canary", "default-safe-profile", str(output), "64"],
                directory, canary=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, (FIXED_FAILURE + "\n").encode())
        self.assertEqual(summary, (FIXED_FAILURE + "\n").encode())
        self.assertNotIn(pin, result.stdout + result.stderr + summary)
        self.assertIn(pin, logged)

    def test_wrapper_passes_through_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                ["true"], directory)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, (FIXED_STEP_PASS + "\n").encode())
            self.assertEqual(result.stderr, b"")
            self.assertEqual(summary, (FIXED_STEP_PASS + "\n").encode())
            self.assertNotIn(b"canary", result.stdout + summary)
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                ["true"], directory, canary=True)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, (FIXED_PASS + "\n").encode())
            self.assertEqual(result.stderr, b"")
            self.assertEqual(summary, (FIXED_PASS + "\n").encode())
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                ["sh", "-c", "exit 7"], directory)
            self.assertEqual(result.returncode, 7)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr,
                             (FIXED_STEP_FAILURE + "\n").encode())
            self.assertEqual(summary,
                             (FIXED_STEP_FAILURE + "\n").encode())
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                ["sh", "-c", "exit 7"], directory, canary=True)
            self.assertEqual(result.returncode, 7)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, (FIXED_FAILURE + "\n").encode())
            self.assertEqual(summary, (FIXED_FAILURE + "\n").encode())

    def test_wrapper_survives_signal_crash(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                ["bash", "-c", "kill -SEGV $$"], directory)
        self.assertEqual(result.returncode, 139)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr,
                         (FIXED_STEP_FAILURE + "\n").encode())
        self.assertEqual(summary, (FIXED_STEP_FAILURE + "\n").encode())

    def test_wrapper_keeps_exit_code_when_emit_fails(self):
        # F5 note: a summary write failure loses the artifact file (the
        # upload warns) but never the verdict: the step exit code is
        # preserved and the console carries the failure lines, so the
        # loss is diagnosable redundancy, not silent evidence loss.
        for argv, code in ((["true"], 0), (["sh", "-c", "exit 7"], 7)):
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                summary = directory / "is-a-directory"
                summary.mkdir()
                env = dict(os.environ, RUNNER_TEMP=str(directory))
                result = subprocess.run(
                    [str(ROOT / "scripts/ci/run-private.sh"), str(summary),
                     "--", *argv],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env=env, cwd=ROOT)
                self.assertEqual(result.returncode, code)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"cannot write summary", result.stderr)
                self.assertIn(b"run-private.sh: summary emitter failed",
                              result.stderr)

    def test_step_scripts_refuse_direct_run(self):
        for rel in ("scripts/ci/release-build-step.sh",
                    "scripts/ci/system-scope-cells-step.sh",
                    "scripts/ci/validate-system-records-step.sh",
                    "scripts/ci/release-receipt-summary-step.sh",
                    "scripts/ci/assemble-release-step.sh"):
            with self.subTest(rel=rel):
                direct = subprocess.run(
                    [str(ROOT / rel)], capture_output=True, check=False)
                self.assertEqual(direct.returncode, 2)
                self.assertIn(b"run only via scripts/ci/run-private.sh",
                              direct.stderr)


class OracleRedactionTests(unittest.TestCase):
    """Devin fix7 #2 sites: planted bytes never reach oracle output."""

    def test_bench_oracle_reports_counts_not_lines(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        secret = pin.decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "trace_bound.txt"
            trace.write_text(
                "CAPTURE privacy=allowlisted\n"
                f"00:00:00.000000 pid 1 tid 1 {secret} -> CKR_OK 1us\n"
                f"00:00:00.000001 pid 1 tid 1 {secret} -> CKR_OK 1us\n")
            result = subprocess.run(
                [sys.executable, "-I",
                 str(ROOT / "scripts/lane-bench-overhead-oracle-1.py"),
                 str(trace)],
                capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(pin, result.stdout + result.stderr)

    def test_lane16_oracle_reports_nothing_contentful(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            observed = Path(directory) / "observed.json"
            observed.write_text(json.dumps({
                "evidence": {"table_entries": 0,
                             "note": pin.decode("ascii")}}))
            result = subprocess.run(
                [sys.executable, "-I",
                 str(ROOT / "scripts/lane-receipt-lane16-oracle-3.py"),
                 str(observed), "never"],
                capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(pin, result.stdout + result.stderr)

    def test_loader_lifetimes_names_lines_not_bytes(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        lifetimes = load_path(
            ROOT / "scripts/qualify-loader-lifetimes.py",
            "boundary_lifetimes")
        _, _, _, errors = lifetimes.parse_trace(
            "CAPTURE x\nBOGUS-" + pin.decode("ascii") + "-RECORD\n")
        self.assertTrue(errors)
        for error in errors:
            self.assertNotIn(pin.decode("ascii"), error)


class EmitterTests(unittest.TestCase):
    def test_pass_renders_exact_constant(self):
        self.assertEqual(emit.render_privacy_passed(), FIXED_PASS)
        self.assertEqual(emit.PASS_MESSAGES, {"canary_passed": FIXED_PASS})

    def test_step_failure_renders_exact_constant(self):
        self.assertEqual(emit.render_step_failure(), FIXED_STEP_FAILURE)
        self.assertEqual(emit.STEP_FAILURE, FIXED_STEP_FAILURE)

    def test_step_pass_renders_exact_constant(self):
        self.assertEqual(emit.render_step_passed(), FIXED_STEP_PASS)
        self.assertEqual(emit.STEP_PASSED, FIXED_STEP_PASS)

    def test_emit_cli_maps_returncode(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            passed = directory / "pass.summary"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/_canary_emit.py"),
                 "emit", "0", str(passed)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, FIXED_STEP_PASS + "\n")
            self.assertEqual(result.stderr, "")
            self.assertEqual(passed.read_text(), FIXED_STEP_PASS + "\n")
            canary_passed = directory / "canary-pass.summary"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/_canary_emit.py"),
                 "emit", "--canary", "0", str(canary_passed)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, FIXED_PASS + "\n")
            self.assertEqual(result.stderr, "")
            self.assertEqual(canary_passed.read_text(), FIXED_PASS + "\n")
            failed = directory / "fail.summary"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/_canary_emit.py"),
                 "emit", "3", str(failed)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, FIXED_STEP_FAILURE + "\n")
            self.assertEqual(failed.read_text(), FIXED_STEP_FAILURE + "\n")
            canary_failed = directory / "canary-fail.summary"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/_canary_emit.py"),
                 "emit", "--canary", "3", str(canary_failed)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, FIXED_FAILURE + "\n")
            self.assertEqual(canary_failed.read_text(), FIXED_FAILURE + "\n")

    def test_emit_cli_rejects_misuse(self):
        with tempfile.TemporaryDirectory():
            for argv in ([], ["emit"], ["emit", "x", "y"],
                        ["emit", "0"], ["bogus", "0", "y"],
                        ["emit", "--canary"], ["emit", "--canary", "x", "y"],
                        ["emit", "0", "y", "--canary"],
                        ["emit", "--canary", "0"]):
                with self.subTest(argv=argv):
                    result = subprocess.run(
                        [sys.executable, "-I",
                         str(ROOT / "scripts/_canary_emit.py"), *argv],
                        capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
