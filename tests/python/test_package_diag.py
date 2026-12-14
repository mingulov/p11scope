#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Bounded failure diagnostics for the package-preview build step.

When the package job fails, "Build and assemble public package" has
withheld its output by design (scripts/ci/run-private.sh) and the
public upload is skipped, so a failure used to show only a masked
constant with no evidence
(PACKAGE-FINALIZER-ARTIFACT-LEDGER-UNRECORDED). The workflow now
assembles a bounded bundle -- the stderr tail, facts.log, the terminal
status and the failing step name -- and retains it as a separate
non-public artifact. These tests pin the assembler bounds and the
workflow wiring; the mutant tests prove removing the failure upload,
its failure-only gate, or any bound fails.
"""

import copy
import fnmatch
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/package-preview.yml"
ASSEMBLER = ROOT / "scripts/ci/assemble-package-diag.sh"

STEP_NAME = "Build and assemble public package"
ASSEMBLY_STEP = "Assemble package failure diagnostics"
UPLOAD_STEP = "Retain package failure diagnostics"
BUILD_RUN = (
    "scripts/ci/run-private.sh "
    "$RUNNER_TEMP/release-evidence/receipt/canary.summary -- "
    "scripts/ci/release-build-step.sh $RUNNER_TEMP/release-evidence "
    "$CAPTURE_MODE $PUBLIC_DIRECTORY"
)
ASSEMBLY_RUN = (
    "scripts/ci/assemble-package-diag.sh $RUNNER_TEMP/release-evidence "
    "${{ matrix.mode }} 'Build and assemble public package' "
    "$RUNNER_TEMP/package-diag-${{ matrix.mode }}"
)

STDERR_LINES = 400
STDERR_BYTES = 262144
FACTS_BYTES = 65536
SMALL_BYTES = 4096

BUNDLE_FILES = (
    "stderr-tail.log",
    "facts.log",
    "status.txt",
    "stage.txt",
    "stage-summary.txt",
    "step.txt",
    "README.txt",
)

MODES = ("full", "p0")


def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def package_steps(document):
    return document["jobs"]["package"]["steps"]


def diag_steps(document):
    """(assembly, upload) for the package failure diagnostics.

    Raises AssertionError unless both steps exist with failure-only
    wiring, in order, after the build. The mutant tests prove each
    clause load-bearing.
    """
    steps = package_steps(document)
    names = [item.get("name") for item in steps]
    for wanted in (STEP_NAME, ASSEMBLY_STEP, UPLOAD_STEP):
        if wanted not in names:
            raise AssertionError(f"package step {wanted!r} is missing")
    build_at = names.index(STEP_NAME)
    assembly_at = names.index(ASSEMBLY_STEP)
    upload_at = names.index(UPLOAD_STEP)
    if not build_at < assembly_at < upload_at:
        raise AssertionError("diagnostic steps must follow the build in order")
    assembly = steps[assembly_at]
    upload = steps[upload_at]
    if assembly.get("if") != "failure()":
        raise AssertionError("diagnostic assembly must run only on failure")
    if upload.get("if") != "failure()":
        raise AssertionError("diagnostic upload must run only on failure")
    return assembly, upload


def public_upload(document):
    """The public package upload, selected by name, never by position."""
    return next(
        item for item in package_steps(document)
        if item.get("with", {}).get("name") == "${{ matrix.artifact }}"
    )


def check_diag_wiring(document):
    """The diagnostic steps call the assembler and the reviewed pin."""
    assembly, upload = diag_steps(document)
    if assembly.get("run") != ASSEMBLY_RUN:
        raise AssertionError("diagnostic assembly must call the assembler exactly")
    public = public_upload(document)
    if upload.get("uses") != public.get("uses"):
        raise AssertionError("diagnostic upload must use the reviewed action pin")
    with_ = upload.get("with", {})
    if with_.get("name") != "package-diag-${{ matrix.mode }}":
        raise AssertionError("diagnostic artifact needs its own name")
    if with_.get("path") != "${{ runner.temp }}/package-diag-${{ matrix.mode }}/":
        raise AssertionError("diagnostic upload needs its own path")
    if with_.get("if-no-files-found") != "error":
        raise AssertionError("an empty diagnostic bundle must fail loudly")
    if with_.get("retention-days") != 14:
        raise AssertionError("diagnostic retention must stay short")


def check_diag_blast_radius(document):
    """The diagnostic artifact cannot reach the public receipt."""
    _, upload = diag_steps(document)
    with_ = upload.get("with", {})
    name, path = with_.get("name", ""), with_.get("path", "")
    if "*" in name:
        raise AssertionError("diagnostic name must not wildcard-match")
    if "matrix.artifact" in name or "matrix.public" in name + path:
        raise AssertionError("diagnostic naming must not drift with the public one")
    if "release-evidence" in path:
        raise AssertionError("diagnostic path must stay out of the evidence tree")
    attest = document["jobs"]["attest"]["steps"]
    pattern = next(
        item for item in attest if "download-artifact" in item.get("uses", "")
    )["with"]["pattern"]
    for mode in MODES:
        rendered = name.replace("${{ matrix.mode }}", mode)
        if fnmatch.fnmatch(rendered, pattern):
            raise AssertionError(
                f"attestation would claim the diagnostic {rendered!r}")
    public = public_upload(document)
    retention = with_.get("retention-days")
    public_retention = public["with"].get("retention-days")
    if not isinstance(retention, int) or retention <= 0 \
            or retention > public_retention:
        raise AssertionError("diagnostic retention must not exceed the public one")


def check_success_path(document):
    """The build body and the public upload are byte-identical."""
    steps = package_steps(document)
    build = next(item for item in steps if item.get("name") == STEP_NAME)
    if build.get("run") != BUILD_RUN:
        raise AssertionError("the build body must stay byte-identical")
    public = public_upload(document)
    if "if" in public:
        raise AssertionError("the public upload stays unconditional")
    with_ = public.get("with", {})
    if with_.get("name") != "${{ matrix.artifact }}":
        raise AssertionError("public artifact name drifted")
    if with_.get("path") != "${{ runner.temp }}/release-evidence/${{ matrix.public }}/":
        raise AssertionError("public artifact path drifted")
    if with_.get("if-no-files-found") != "error":
        raise AssertionError("public upload must still fail on missing files")
    if with_.get("retention-days") != 30:
        raise AssertionError("public retention drifted")


class PackageDiagTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="p11scope-package-diag-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.evidence = self.base / "evidence"
        self.receipt = self.evidence / "receipt"
        self.out = self.base / "diag"
        self.env = dict(os.environ)
        self.env["PKGDIAG_ENV_MARKER"] = "env-marker-must-never-land-7f3a"
        self.env["PKGDIAG_TOKEN_MARKER"] = "ghs_fake-token-marker-9c1e"

    def assemble(self, *args):
        return subprocess.run(
            [str(ASSEMBLER), *args], env=self.env, text=True,
            capture_output=True, timeout=30)

    def run_full_fixture(self):
        self.receipt.mkdir(parents=True)
        lines = [f"stderr line {index:04d}\n" for index in range(1, 402)]
        lines[399] = "ghp_FAKESECRET_poison_line_must_never_print\n"
        lines[400] = "AWS_SECRET_ACCESS_KEY=FAKEPOISON_must_never_print\n"
        (self.receipt / "stderr.log").write_text("".join(lines))
        (self.receipt / "facts.log").write_text(
            "capture_mode\tfull\nterminal_status\t1\n")
        (self.receipt / "status").write_text("1\n")
        (self.receipt / "stage").write_text("build:static-build\n")
        (self.receipt / "canary.summary").write_text(
            "step failed at stage build:static-build; exit 1; output withheld\n")
        return self.assemble(str(self.evidence), "full", STEP_NAME, str(self.out))

    def test_assembler_is_present_and_executable(self):
        self.assertTrue(ASSEMBLER.is_file(), "the diagnostic assembler is missing")
        self.assertTrue(os.access(ASSEMBLER, os.X_OK),
                        "the assembler must run directly")

    def test_full_receipt_assembles_exact_bounded_bundle(self):
        result = self.run_full_fixture()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            sorted(path.name for path in self.out.iterdir()),
            sorted(BUNDLE_FILES))
        lines = (self.receipt / "stderr.log").read_text().splitlines(keepends=True)
        self.assertEqual(len(lines), 401)
        self.assertEqual((self.out / "stderr-tail.log").read_bytes(),
                         "".join(lines[1:]).encode())
        self.assertEqual((self.out / "facts.log").read_bytes(),
                         (self.receipt / "facts.log").read_bytes())
        self.assertEqual((self.out / "status.txt").read_bytes(), b"1\n")
        self.assertEqual((self.out / "stage.txt").read_bytes(),
                         b"build:static-build\n")
        self.assertEqual(
            (self.out / "stage-summary.txt").read_bytes(),
            (self.receipt / "canary.summary").read_bytes())
        self.assertEqual((self.out / "step.txt").read_bytes(),
                         f"step: {STEP_NAME}\nmode: full\n".encode())
        self.assertEqual(
            (self.out / "README.txt").read_text(),
            f"package failure diagnostics for '{STEP_NAME}' (mode full)\n"
            f"evidence: {self.evidence}\n"
            f"bounds: stderr last {STDERR_LINES} lines then last "
            f"{STDERR_BYTES} bytes; facts.log first {FACTS_BYTES} bytes; "
            f"status, stage, summary first {SMALL_BYTES} bytes each\n"
            "missing: none\n")
        reported = {}
        for line in result.stdout.splitlines():
            match = re.fullmatch(r"pkgdiag: wrote (\S+) \(\s*(\d+) bytes\)", line)
            self.assertIsNotNone(match, f"unexpected assembler output: {line!r}")
            reported[match.group(1)] = int(match.group(2))
        self.assertEqual(sorted(reported), sorted(BUNDLE_FILES))
        for name, count in reported.items():
            self.assertEqual(count, (self.out / name).stat().st_size,
                             f"byte count for {name} is wrong")
        for poison in ("ghp_FAKESECRET_poison_line_must_never_print",
                       "AWS_SECRET_ACCESS_KEY=FAKEPOISON_must_never_print",
                       "stderr line 0399",
                       "terminal_status\t1",
                       "step failed at stage build:static-build",
                       self.env["PKGDIAG_ENV_MARKER"],
                       self.env["PKGDIAG_TOKEN_MARKER"]):
            self.assertNotIn(poison, result.stdout,
                             "assembler stdout must carry no contents")
        for path in self.out.iterdir():
            content = path.read_bytes()
            self.assertNotIn(self.env["PKGDIAG_ENV_MARKER"].encode(), content)
            self.assertNotIn(self.env["PKGDIAG_TOKEN_MARKER"].encode(), content)

    def assert_bundle_bytes(self, path, expected, label):
        # Byte-exact without a megabyte diff on failure.
        observed = path.read_bytes()
        self.assertEqual(len(observed), len(expected), f"{label}: length")
        self.assertEqual(
            hashlib.sha256(observed).hexdigest(),
            hashlib.sha256(expected).hexdigest(), f"{label}: bytes")

    def test_stderr_tail_applies_line_then_byte_cap(self):
        # 401 lines whose last 400 total exactly one byte over the cap:
        # the line cap drops the head line, the byte cap the head byte.
        self.receipt.mkdir(parents=True)
        head = "outside the line window\n"
        body = "x" * 655 + "\n"
        last = "y" * 400 + "\n"
        window = body * 399 + last
        self.assertEqual(len(window.encode()), STDERR_BYTES + 1)
        (self.receipt / "stderr.log").write_text(head + window)
        result = self.assemble(str(self.evidence), "p0", STEP_NAME, str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_bundle_bytes(self.out / "stderr-tail.log",
                                 window.encode()[1:], "stderr tail")

    def test_facts_log_capped_to_first_64kib(self):
        self.receipt.mkdir(parents=True)
        (self.receipt / "facts.log").write_bytes(b"f" * FACTS_BYTES + b"\n")
        result = self.assemble(str(self.evidence), "full", STEP_NAME, str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / "facts.log").read_bytes(), b"f" * FACTS_BYTES)

    def test_small_files_copied_verbatim_and_capped(self):
        self.receipt.mkdir(parents=True)
        (self.receipt / "status").write_bytes(b"9" * (SMALL_BYTES + 904) + b"\n")
        (self.receipt / "stage").write_text("build:finalize\n")
        result = self.assemble(str(self.evidence), "full", STEP_NAME, str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / "status.txt").read_bytes(), b"9" * SMALL_BYTES)
        self.assertEqual((self.out / "stage.txt").read_bytes(), b"build:finalize\n")

    def test_missing_receipt_still_uploads_minimum_bundle(self):
        self.evidence.mkdir(parents=True)
        result = self.assemble(str(self.evidence), "full", STEP_NAME, str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            sorted(path.name for path in self.out.iterdir()),
            sorted(BUNDLE_FILES))
        for name in ("stderr-tail.log", "facts.log", "status.txt",
                     "stage.txt", "stage-summary.txt"):
            self.assertEqual((self.out / name).read_bytes(), b"unavailable\n", name)
        self.assertEqual((self.out / "step.txt").read_bytes(),
                         f"step: {STEP_NAME}\nmode: full\n".encode())
        self.assertIn("missing: stderr.log facts.log status stage canary.summary\n",
                      (self.out / "README.txt").read_text())

    def test_missing_evidence_dir_still_uploads_minimum_bundle(self):
        result = self.assemble(str(self.evidence), "p0", STEP_NAME, str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            sorted(path.name for path in self.out.iterdir()),
            sorted(BUNDLE_FILES))
        self.assertEqual((self.out / "stderr-tail.log").read_bytes(),
                         b"unavailable\n")
        self.assertIn("missing: stderr.log facts.log status stage canary.summary\n",
                      (self.out / "README.txt").read_text())

    def test_symlinked_sources_are_refused_not_followed(self):
        self.receipt.mkdir(parents=True)
        secret = self.base / "secret.txt"
        secret.write_text("SYMLINK-TARGET-SECRET-do-not-stage\n")
        (self.receipt / "stderr.log").symlink_to(secret)
        (self.receipt / "facts.log").symlink_to(secret)
        (self.receipt / "status").write_text("3\n")
        result = self.assemble(str(self.evidence), "full", STEP_NAME, str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / "stderr-tail.log").read_bytes(),
                         b"unavailable\n")
        self.assertEqual((self.out / "facts.log").read_bytes(), b"unavailable\n")
        self.assertEqual((self.out / "status.txt").read_bytes(), b"3\n")
        for path in self.out.iterdir():
            self.assertNotIn(b"SYMLINK-TARGET-SECRET", path.read_bytes(),
                             f"symlink target leaked into {path.name}")

    def test_symlinked_receipt_dir_is_refused(self):
        real = self.base / "real-receipt"
        real.mkdir(parents=True)
        (real / "status").write_text("0\n")
        self.evidence.mkdir(parents=True)
        self.receipt.symlink_to(real, target_is_directory=True)
        result = self.assemble(str(self.evidence), "full", STEP_NAME, str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.out / "status.txt").read_bytes(), b"unavailable\n")
        self.assertIn("missing: stderr.log facts.log status stage canary.summary\n",
                      (self.out / "README.txt").read_text())

    def test_usage_refuses_wrong_arity(self):
        for argv in ((), ("only",), ("a", "b", "c"), ("a", "b", "c", "d", "e")):
            with self.subTest(argv=argv):
                result = self.assemble(*argv)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("usage:", result.stderr)

    def test_bounds_are_pinned_in_the_assembler(self):
        text = ASSEMBLER.read_text()
        found = dict(re.findall(r"^DIAG_([A-Z_]+)=(\d+)$", text, re.M))
        self.assertEqual(found.get("STDERR_LINES"), str(STDERR_LINES))
        self.assertEqual(found.get("STDERR_BYTES"), str(STDERR_BYTES))
        self.assertEqual(found.get("FACTS_BYTES"), str(FACTS_BYTES))
        self.assertEqual(found.get("SMALL_BYTES"), str(SMALL_BYTES))

    def test_script_contains_no_env_or_content_dump(self):
        text = ASSEMBLER.read_text()
        for pattern in (r"(?m)^\s*env\b", r"\bprintenv\b", r"set\s+-[a-z]*x",
                        r"\bdeclare\s+-p\b", r"(?m)^\s*set\s*$"):
            self.assertIsNone(re.search(pattern, text),
                              f"assembler must not dump the environment: {pattern}")
        self.assertNotIn("diag_report \"$@\"", text)
        self.assertNotIn("printf '%s' \"$@\"", text)

    def write_mutant(self, anchor, replacement):
        text = ASSEMBLER.read_text()
        self.assertEqual(text.count(anchor), 1, f"anchor drifted: {anchor}")
        mutant = self.base / "mutant-assembler.sh"
        mutant.write_text(text.replace(anchor, replacement, 1))
        mutant.chmod(0o700)
        return mutant

    def run_mutant(self, mutant, *args):
        return subprocess.run(
            [str(mutant), *args], env=self.env, text=True,
            capture_output=True, timeout=30)

    def test_mutant_bounds_are_load_bearing(self):
        # Every bound the suite pins must move its output when bumped.
        # Each probe saturates only its own cap: a byte-saturating
        # fixture would mask the line-cap mutant behind the byte cap.
        line_probe = "".join(f"line {index}\n" for index in range(401))
        byte_probe = "x" * 655 + "\n"
        byte_probe = byte_probe * 399 + "y" * 400 + "\n"
        self.assertEqual(len(byte_probe.encode()), STDERR_BYTES + 1)
        cases = (
            ("DIAG_STDERR_LINES=400", "DIAG_STDERR_LINES=401",
             "stderr.log", line_probe.encode(), "stderr-tail.log"),
            ("DIAG_STDERR_BYTES=262144", "DIAG_STDERR_BYTES=262145",
             "stderr.log", byte_probe.encode(), "stderr-tail.log"),
            ("DIAG_FACTS_BYTES=65536", "DIAG_FACTS_BYTES=65537",
             "facts.log", b"f" * (FACTS_BYTES + 1), "facts.log"),
            ("DIAG_SMALL_BYTES=4096", "DIAG_SMALL_BYTES=4097",
             "status", b"9" * (SMALL_BYTES + 1), "status.txt"),
        )
        for anchor, bumped, source, probe, name in cases:
            with self.subTest(mutant=anchor):
                case = self.base / re.sub(r"\W+", "-", anchor)
                evidence = case / "evidence"
                receipt = evidence / "receipt"
                receipt.mkdir(parents=True)
                (receipt / source).write_bytes(probe)
                good_out = case / "pinned"
                good = self.assemble(str(evidence), "full", STEP_NAME,
                                     str(good_out))
                self.assertEqual(good.returncode, 0, good.stderr)
                pinned = (good_out / name).read_bytes()
                mutant = self.write_mutant(anchor, bumped)
                mutant_out = case / "mutant"
                result = self.run_mutant(
                    mutant, str(evidence), "full", STEP_NAME, str(mutant_out))
                self.assertEqual(result.returncode, 0, result.stderr)
                observed = (mutant_out / name).read_bytes()
                self.assertFalse(
                    len(observed) == len(pinned)
                    and hashlib.sha256(observed).digest()
                    == hashlib.sha256(pinned).digest(),
                    f"{anchor} is not load-bearing")

    def test_mutant_symlink_guard_is_load_bearing(self):
        self.receipt.mkdir(parents=True)
        secret = self.base / "secret.txt"
        secret.write_text("SYMLINK-TARGET-SECRET-do-not-stage\n")
        (self.receipt / "stderr.log").symlink_to(secret)
        mutant = self.write_mutant('[ ! -L "$1" ]', 'true')
        out = self.base / "mutant-out"
        result = self.run_mutant(
            mutant, str(self.evidence), "full", STEP_NAME, str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((out / "stderr-tail.log").read_bytes(),
                         secret.read_bytes())

    def test_mutant_unavailable_fallback_is_load_bearing(self):
        text = ASSEMBLER.read_text()
        self.assertEqual(text.count("printf 'unavailable\\n'"), 2,
                         "fallback anchor drifted")
        mutant = self.base / "mutant-assembler.sh"
        mutant.write_text(text.replace("printf 'unavailable\\n'", "printf ''"))
        mutant.chmod(0o700)
        self.evidence.mkdir(parents=True)
        out = self.base / "mutant-out"
        result = self.run_mutant(
            str(mutant), str(self.evidence), "full", STEP_NAME, str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((out / "stderr-tail.log").read_bytes(), b"")

    def test_mutant_usage_gate_is_load_bearing(self):
        mutant = self.write_mutant('[ "$#" -eq 4 ]', '[ "$#" -ge 0 ]')
        result = self.run_mutant(mutant)
        self.assertNotEqual(result.returncode, 2,
                            "the usage gate is not load-bearing")

    def test_failure_diagnostic_steps_run_only_on_failure(self):
        check_diag_wiring(workflow())

    def test_diagnostic_artifact_stays_out_of_the_public_receipt(self):
        check_diag_blast_radius(workflow())

    def test_success_path_is_unchanged(self):
        check_success_path(workflow())

    def remove_step(self, document, name):
        document["jobs"]["package"]["steps"] = [
            item for item in document["jobs"]["package"]["steps"]
            if item.get("name") != name
        ]
        return document

    def step_by_name(self, document, name):
        return next(item for item in package_steps(document)
                    if item.get("name") == name)

    def test_removing_the_failure_steps_fails_the_lint(self):
        # Killing test: the pre-change workflow (neither step) and each
        # single removal must fail the same checks the positives run.
        pre_change = self.remove_step(
            self.remove_step(copy.deepcopy(workflow()), ASSEMBLY_STEP),
            UPLOAD_STEP)
        with self.assertRaises(AssertionError):
            check_diag_wiring(pre_change)
        with self.assertRaises(AssertionError):
            check_diag_blast_radius(pre_change)
        for name in (ASSEMBLY_STEP, UPLOAD_STEP):
            with self.subTest(removed=name):
                mutant = self.remove_step(copy.deepcopy(workflow()), name)
                with self.assertRaises(AssertionError):
                    check_diag_wiring(mutant)

    def test_weakening_the_failure_wiring_fails_the_lint(self):
        # Every wiring clause the positives pin must fail when dropped.
        def mutate(label, edit, check):
            with self.subTest(mutant=label):
                mutant = copy.deepcopy(workflow())
                edit(mutant)
                with self.assertRaises(AssertionError, msg=label):
                    check(mutant)

        def drop_gate(step):
            def edit(mutant):
                del self.step_by_name(mutant, step)["if"]
            return edit

        mutate("assembly gate dropped", drop_gate(ASSEMBLY_STEP), check_diag_wiring)
        mutate("upload gate dropped", drop_gate(UPLOAD_STEP), check_diag_wiring)

        def edit_argv(mutant):
            step = self.step_by_name(mutant, ASSEMBLY_STEP)
            step["run"] = step["run"].replace(
                " $RUNNER_TEMP/package-diag-${{ matrix.mode }}", "", 1)

        mutate("assembler argv shortened", edit_argv, check_diag_wiring)

        def edit_order(mutant):
            steps = package_steps(mutant)
            names = [item.get("name") for item in steps]
            assembly = steps.pop(names.index(ASSEMBLY_STEP))
            names = [item.get("name") for item in steps]
            steps.insert(names.index(UPLOAD_STEP) + 1, assembly)

        mutate("assembly runs after the upload", edit_order, check_diag_wiring)

        def edit_pin(mutant):
            self.step_by_name(mutant, UPLOAD_STEP)["uses"] = \
                "actions/upload-artifact@ffffffffffffffffffffffffffffffffffffffff"

        mutate("upload pin drifted", edit_pin, check_diag_wiring)

        def edit_name(mutant):
            self.step_by_name(mutant, UPLOAD_STEP)["with"]["name"] = \
                "${{ matrix.artifact }}"

        mutate("diagnostic named as the public artifact", edit_name,
               check_diag_blast_radius)

        def edit_path(mutant):
            self.step_by_name(mutant, UPLOAD_STEP)["with"]["path"] = \
                "${{ runner.temp }}/release-evidence/diag/"

        mutate("diagnostic path inside the evidence tree", edit_path,
               check_diag_blast_radius)

        def edit_retention(mutant):
            self.step_by_name(mutant, UPLOAD_STEP)["with"]["retention-days"] = 60

        mutate("diagnostic retention past the public one", edit_retention,
               check_diag_blast_radius)

        def edit_build(mutant):
            self.step_by_name(mutant, STEP_NAME)["run"] += " --extra-flag"

        mutate("build body changed", edit_build, check_success_path)

        def edit_public_gate(mutant):
            public_upload(mutant)["if"] = "success()"

        mutate("public upload gated", edit_public_gate, check_success_path)

    def test_checks_do_not_depend_on_upload_order(self):
        # The success and failure uploads have disjoint conditions, so
        # their relative order is free: moving the public upload after
        # the diagnostic steps must keep every check green. This proves
        # the checks select by name instead of passing vacuously on
        # positions.
        mutant = copy.deepcopy(workflow())
        steps = package_steps(mutant)
        public_at = next(
            index for index, item in enumerate(steps)
            if item.get("with", {}).get("name") == "${{ matrix.artifact }}")
        public = steps.pop(public_at)
        steps.append(public)
        check_diag_wiring(mutant)
        check_diag_blast_radius(mutant)
        check_success_path(mutant)


if __name__ == "__main__":
    unittest.main()
