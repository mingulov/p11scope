#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CI privacy boundary: lane steps run wrapped, uploads are summaries.

Every CI step that can see capture/trace/evidence bytes in the canary
workflows runs through scripts/ci/run-private.sh, which hides the
command's stdio in an unuploaded runner-local file and prints/uploads
only the constant summary from _canary_emit. Upload steps in those jobs
carry only emitter-written summaries or explicitly audited artifacts
(binaries, digests, verdicts, counts, and the one bounded failure
bundle). Setup steps that read no artifacts stay unwrapped so build
failures keep triageable output; the test verifies they name no lane
script. The failure-bundle assembly stays unwrapped too: it prints
only staged file names and byte counts, never contents.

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
    "ci.yml": ("privileged-e2e", "release-preview"),
    "ci-scripts.yml": ("scripts",),
    "privileged-installed.yml": ("privacy-canaries",),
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
    "${{ runner.temp }}/canary.summary",
    "/var/tmp/p11scope-ws-tmp/system-cells.summary",
    "/var/tmp/p11scope-ws-tmp/system-records.summary",
}

# Non-log uploads with audited content (binaries, digests, verdicts,
# counts), plus the one audited bounded failure bundle. Nothing here
# may end in .log or name a log/tail file.
_AUDITED_UPLOADS = {
    # Release binaries, digests and notices; built outputs, no logs.
    "${{ runner.temp }}/release-evidence/public/": "package binaries",
    "${{ runner.temp }}/release-evidence/public-p0/": "package binaries",
    "${{ runner.temp }}/release-evidence/${{ matrix.public }}/":
        "package binaries",
    # Package failure bundle (failure-only, 14-day retention,
    # attestation-excluded): the release-body stderr tail (last 400
    # lines, 256 KiB), facts.log (64 KiB), terminal status, stage
    # records and step name. No environment, no secrets, no payloads;
    # the assembler prints only file names and byte counts
    # (tests/python/test_package_diag.py pins every bound).
    "${{ runner.temp }}/package-diag-${{ matrix.mode }}/":
        "bounded failure bundle",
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
    ("package-preview.yml", "package"): 14,
    ("ci-scripts.yml", "scripts"): 104,
    ("ci.yml", "privileged-e2e"): 13,
    ("ci.yml", "release-preview"): 23,
    ("privileged-installed.yml", "privacy-canaries"): 8,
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
        "Assemble package failure diagnostics",
    }),
    ("ci-scripts.yml", "scripts"): frozenset({
        "Cache keys",
        "Check pinned offline inputs and release runner inputs",
        "Check the workflow rules, the reuse plan and the delivery routes",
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
_PINNED_NAMED_STEPS[("privileged-installed.yml", "privacy-canaries")] = frozenset({
    "Install packaged bpftool",
    "Reconstruct pinned dependency sources",
    "Run the privacy canary matrix",
})
_PINNED_UPLOADS = {
    ("upgrade-cells.yml", "package-v072"): frozenset({
        "${{ runner.temp }}/release-evidence/receipt/canary.summary",
        "${{ runner.temp }}/release-evidence/public/",
    }),
    ("package-preview.yml", "package"): frozenset({
        "${{ runner.temp }}/release-evidence/${{ matrix.public }}/",
        "${{ runner.temp }}/package-diag-${{ matrix.mode }}/",
    }),
    ("ci-scripts.yml", "scripts"): frozenset(),
    ("privileged-installed.yml", "privacy-canaries"): frozenset({
        "${{ runner.temp }}/canary.summary",
    }),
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
        # The one pure canary checker: the live matrix, never its
        # self-test (which sees nothing).
        self.assertEqual(claimed, [("privileged-installed.yml",
                                    "privacy-canaries",
                                    "Run the privacy canary matrix")])
        body = dict(_parse_workflow("privileged-installed.yml")
                    ["privacy-canaries"]["run"])["Run the privacy canary matrix"]
        self.assertTrue(body.strip().endswith(" scripts/verify-canaries.sh"),
                        body)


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
        # The plant rides an evidence extra key (the top level is open
        # per the product schema, but evidence is closed): the boundary
        # names it in the refusal, so the pin still reaches the private
        # log exactly as before.
        pin = canary_checker.fixture_sentinels()["PIN"]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            output = directory / "evil.output"
            output.write_text(json.dumps(
                {"schema": "x", "lane": "x", "capture": {"modules": []},
                 "evidence": {"WRONG-" + pin.decode("ascii"): 0},
                 "functions": []}))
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

    def test_wrapper_names_reported_stage_on_failure(self):
        staged = ("step failed at stage build:hostile-smoke; exit 7; "
                  "output withheld")
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, logged = self._run_wrapped(
                ["bash", "-c",
                 'echo "build:hostile-smoke" >"$RUN_PRIVATE_STAGE_FILE"; '
                 "echo body-output; exit 7"],
                directory)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, (staged + "\n").encode())
        self.assertEqual(summary, (staged + "\n").encode())
        self.assertIn(b"body-output", logged)
        self.assertNotIn(b"body-output",
                         result.stdout + result.stderr + summary)

    def test_wrapper_ignores_missing_or_invalid_stage(self):
        pin = canary_checker.fixture_sentinels()["PIN"]
        # No token written: the plain line, same exit code.
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                ["sh", "-c", "exit 5"], directory)
        self.assertEqual(result.returncode, 5)
        self.assertEqual(result.stderr,
                         (FIXED_STEP_FAILURE + "\n").encode())
        self.assertEqual(summary, (FIXED_STEP_FAILURE + "\n").encode())
        # A garbage token -- even carrying the plant -- can only
        # render the plain line, never its own bytes.
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                ["bash", "-c",
                 f'printf "%s" "{pin.decode("ascii")}" '
                 '>"$RUN_PRIVATE_STAGE_FILE"; exit 5'],
                directory)
        self.assertEqual(result.returncode, 5)
        self.assertEqual(result.stderr,
                         (FIXED_STEP_FAILURE + "\n").encode())
        self.assertEqual(summary, (FIXED_STEP_FAILURE + "\n").encode())
        self.assertNotIn(pin, result.stdout + result.stderr + summary)

    def test_wrapper_ignores_stage_on_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                ["bash", "-c",
                 'echo "build:discover" >"$RUN_PRIVATE_STAGE_FILE"; true'],
                directory)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, (FIXED_STEP_PASS + "\n").encode())
        self.assertEqual(summary, (FIXED_STEP_PASS + "\n").encode())

    def test_wrapper_creates_missing_summary_parent(self):
        # The summary path must not depend on a child-created
        # receipt: the wrapper owns the parent, so a pre-receipt
        # refusal still lands its staged line. Exit code preserved.
        staged = ("step failed at stage build:discover; exit 3; "
                  "output withheld")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            summary = directory / "absent" / "nested" / "step.summary"
            env = dict(os.environ, RUNNER_TEMP=str(directory))
            result = subprocess.run(
                [str(ROOT / "scripts/ci/run-private.sh"), str(summary),
                 "--", "bash", "-c",
                 'echo "build:discover" >"$RUN_PRIVATE_STAGE_FILE"; '
                 "exit 3"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, cwd=ROOT)
            self.assertEqual(result.returncode, 3)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, (staged + "\n").encode())
            self.assertTrue(summary.is_file())
            self.assertEqual(summary.read_bytes(),
                             (staged + "\n").encode())
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            summary = directory / "absent" / "step.summary"
            env = dict(os.environ, RUNNER_TEMP=str(directory))
            result = subprocess.run(
                [str(ROOT / "scripts/ci/run-private.sh"), str(summary),
                 "--", "true"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, cwd=ROOT)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, (FIXED_STEP_PASS + "\n").encode())
            self.assertEqual(summary.read_bytes(),
                             (FIXED_STEP_PASS + "\n").encode())

    def test_wrapper_canary_wins_over_stage(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            result, summary, _ = self._run_wrapped(
                ["bash", "-c",
                 'echo "build:discover" >"$RUN_PRIVATE_STAGE_FILE"; '
                 "exit 3"],
                directory, canary=True)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stderr, (FIXED_FAILURE + "\n").encode())
        self.assertEqual(summary, (FIXED_FAILURE + "\n").encode())


class StageReferenceTests(unittest.TestCase):
    def test_only_release_step_writes_stage_file(self):
        # The stage file is a private wrapper/leaf convention: only
        # the wrapper (which exports it) and the release step (which
        # reports its stages) may reference it, so no other wrapped
        # step can misattribute a failure class. Workflows pass no
        # stage paths; the emitter takes the wrapper's own sibling.
        holders = set()
        for base in (ROOT / "scripts", WORKFLOWS):
            for path in sorted(base.rglob("*")):
                if not path.is_file() or path.is_symlink():
                    continue
                try:
                    text = path.read_text(encoding="utf-8")
                except (OSError, UnicodeError):
                    continue
                if "RUN_PRIVATE_STAGE_FILE" in text:
                    holders.add(str(path.relative_to(ROOT)))
        self.assertEqual(holders, {
            "scripts/ci/run-private.sh",
            "scripts/ci/release-build-step.sh",
        })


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
                        ["emit", "--canary", "0"],
                        ["emit", "--stage-file"],
                        ["emit", "--stage-file", "f"],
                        ["emit", "--stage-file", "f", "x", "y", "z"],
                        ["emit", "0", "y", "--stage-file", "f"],
                        ["emit", "--canary", "--stage-file"],
                        ["emit", "--stage-file", "f", "--canary", "0", "y"]):
                with self.subTest(argv=argv):
                    result = subprocess.run(
                        [sys.executable, "-I",
                         str(ROOT / "scripts/_canary_emit.py"), *argv],
                        capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("usage:", result.stderr)

    def test_release_stages_match_pinned_enum(self):
        self.assertEqual(tuple(emit.RELEASE_STAGES), (
            "build:preflight",
            "build:privacy-gate",
            "build:attach-e2e",
            "build:static-build",
            "build:discover",
            "build:helper-smoke",
            "build:static-smoke",
            "build:hostile-smoke",
            "build:dist",
            "build:finalize",
            "build:unknown",
            "export-source",
            "release-notices",
            "package-release",
        ))
        self.assertEqual(
            emit.STEP_STAGE_FAILURE,
            "step failed at stage {stage}; exit {code}; output withheld")

    def test_stage_failure_renders_exact_lines(self):
        for stage in emit.RELEASE_STAGES:
            for code in (1, 2, 37, 77, 139, 255):
                with self.subTest(stage=stage, code=code):
                    self.assertEqual(
                        emit.render_step_stage_failure(stage, code),
                        f"step failed at stage {stage}; exit {code}; "
                        "output withheld")

    def test_stage_failure_rejects_nonmember_and_bad_codes(self):
        for stage in ("", "build", "build:", "build:EVIL",
                      "build:discover ", " export-source",
                      "export-source\npackage-release",
                      "build:discover\nprivacy canary passed",
                      "../../../etc/passwd", "step failed; output withheld",
                      None, 0, b"build:discover"):
            with self.subTest(stage=stage):
                with self.assertRaises(ValueError):
                    emit.render_step_stage_failure(stage, 1)
        for code in (0, -1, 256, 999, "1", None, True, 1.0):
            with self.subTest(code=code):
                with self.assertRaises(TypeError):
                    emit.render_step_stage_failure("build:discover", code)

    def test_read_stage_token_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            self.assertIsNone(emit.read_stage_token(None))
            self.assertIsNone(
                emit.read_stage_token(directory / "missing"))
            empty = directory / "empty.stage"
            empty.write_text("")
            self.assertIsNone(emit.read_stage_token(empty))
            blank = directory / "blank.stage"
            blank.write_text("  \n")
            self.assertIsNone(emit.read_stage_token(blank))
            garbage = directory / "garbage.stage"
            garbage.write_text("not a stage\n")
            self.assertIsNone(emit.read_stage_token(garbage))
            valid = directory / "valid.stage"
            valid.write_text("build:discover\n")
            self.assertEqual(emit.read_stage_token(valid),
                             "build:discover")
            padded = directory / "padded.stage"
            padded.write_text("  export-source  \n")
            self.assertEqual(emit.read_stage_token(padded),
                             "export-source")
            # Only the first line is read: a valid token stays valid
            # even when trailing lines carry garbage, and a garbage
            # first line never resolves through a later valid one.
            trailed = directory / "trailed.stage"
            trailed.write_text("build:discover\nEVIL\n")
            self.assertEqual(emit.read_stage_token(trailed),
                             "build:discover")
            buried = directory / "buried.stage"
            buried.write_text("EVIL\nbuild:discover\n")
            self.assertIsNone(emit.read_stage_token(buried))
            binary = directory / "binary.stage"
            binary.write_bytes(b"\xff\xfe invalid utf-8 \x00\n")
            self.assertIsNone(emit.read_stage_token(binary))
            nested = directory / "nested"
            nested.mkdir()
            self.assertIsNone(emit.read_stage_token(nested))

    def test_emit_cli_stage_file_end_to_end(self):
        staged = ("step failed at stage build:discover; exit 3; "
                  "output withheld")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            token = directory / "token.stage"
            token.write_text("build:discover\n")
            summary = directory / "staged.summary"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/_canary_emit.py"),
                 "emit", "--stage-file", str(token), "3", str(summary)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, staged + "\n")
            self.assertEqual(summary.read_text(), staged + "\n")
            # Every non-token stage input renders the plain line.
            for name, body in (("missing", None), ("empty", ""),
                               ("garbage", "EVIL-DATA\n")):
                with self.subTest(name=name):
                    stage = directory / f"{name}.stage"
                    if body is not None:
                        stage.write_text(body)
                    plain = directory / f"{name}.summary"
                    result = subprocess.run(
                        [sys.executable, "-I",
                         str(ROOT / "scripts/_canary_emit.py"),
                         "emit", "--stage-file", str(stage), "3",
                         str(plain)],
                        capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr,
                                     FIXED_STEP_FAILURE + "\n")
                    self.assertEqual(plain.read_text(),
                                     FIXED_STEP_FAILURE + "\n")
            # A pass stays a pass and a canary stays a canary even
            # when a valid token is present.
            passed = directory / "pass.summary"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/_canary_emit.py"),
                 "emit", "--stage-file", str(token), "0", str(passed)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, FIXED_STEP_PASS + "\n")
            self.assertEqual(passed.read_text(), FIXED_STEP_PASS + "\n")
            canary = directory / "canary.summary"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/_canary_emit.py"),
                 "emit", "--canary", "--stage-file", str(token), "3",
                 str(canary)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, FIXED_FAILURE + "\n")
            self.assertEqual(canary.read_text(), FIXED_FAILURE + "\n")
            # An unbounded failure code fails closed to the plain line.
            unbounded = directory / "unbounded.summary"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/_canary_emit.py"),
                 "emit", "--stage-file", str(token), "999",
                 str(unbounded)],
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, FIXED_STEP_FAILURE + "\n")
            self.assertEqual(unbounded.read_text(),
                             FIXED_STEP_FAILURE + "\n")


if __name__ == "__main__":
    unittest.main()
