#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Exact call-shape pins for the workflow fetch sites.

The placement lint proves every fetch runs inside retry_fetch; this
suite pins WHAT runs inside it at each of the fourteen package-job
sites: the policy tuple (attempts/sleep/timeout), the native retry
flags (Acquire::Retries, curl --retry/--max-time/--retry-max-time),
the snapshot selector and the package lists. Shapes are extracted
from the shfmt AST by the lint checker itself, so a dropped guard
cannot hide behind quoting (one mutant uses a quoted "retry_fetch"
command word with a dropped timeout). One table covers both
workflows, so the files cannot drift. Deleting a guard, a call or a
file's whole subscription fails loudly.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import lint_fetch_placement  # noqa: E402

UPGRADE = ".github/workflows/upgrade-cells.yml"
PREVIEW = ".github/workflows/package-preview.yml"

APT_FLAGS = ("-o", "Acquire::Retries=5", "-o", "Acquire::http::Timeout=300",
             "-o", "Acquire::https::Timeout=300")
CURL_FLAGS = ("-fsSL", "--retry", "3", "--max-time", "300",
              "--retry-max-time", "600")
CARGO_ABOUT_URL = ("https://github.com/EmbarkStudios/cargo-about/releases/"
                   "download/0.9.2/"
                   "cargo-about-0.9.2-x86_64-unknown-linux-musl.tar.gz")
MUSL_URL = "https://musl.libc.org/releases/musl-1.2.5.tar.gz"
# Fallback when musl.libc.org is unreachable: the Debian orig tarball,
# byte-identical (the sha256 check after the fetch pins either source).
MUSL_MIRROR_URL = ("https://deb.debian.org/debian/pool/main/m/musl/"
                   "musl_1.2.5.orig.tar.gz")

# (workflow, stage) -> exact retry_fetch argv. None marks a genuinely
# variable word (the $tools output path, the snapshot selector value):
# its position is pinned, its expansion is not shell.
EXPECTED = {
    (UPGRADE, "setup:apt-update"):
        ("setup:apt-update", "1", "0", "600", "--",
         "sudo", "apt-get", *APT_FLAGS, "update"),
    (UPGRADE, "setup:apt-install"):
        ("setup:apt-install", "1", "0", "600", "--",
         "sudo", "apt-get", *APT_FLAGS, "install", "-y",
         "clang-18", "gcc", "gcc-multilib", "jq", "libseccomp-dev",
         "llvm", "musl-tools", "python3", "python3-yaml", "rpm",
         "softhsm2"),
    (UPGRADE, "setup:bpftool-apt"):
        ("setup:bpftool-apt", "1", "0", "600", "--",
         "sudo", "apt-get", *APT_FLAGS, "install", "-y",
         "linux-tools-generic"),
    (UPGRADE, "setup:cargo-about"):
        ("setup:cargo-about", "1", "0", "660", "--",
         "curl", *CURL_FLAGS, "-o", None, CARGO_ABOUT_URL),
    (UPGRADE, "setup:musl"):
        ("setup:musl", "1", "0", "660", "--",
         "curl", *CURL_FLAGS, "--connect-timeout", "20", "-o", None,
         MUSL_URL),
    (UPGRADE, "setup:musl-mirror"):
        ("setup:musl-mirror", "1", "0", "660", "--",
         "curl", *CURL_FLAGS, "-o", None, MUSL_MIRROR_URL),
    (PREVIEW, "setup:apt-update"):
        ("setup:apt-update", "1", "0", "600", "--",
         "sudo", "apt-get", *APT_FLAGS, "update"),
    (PREVIEW, "setup:apt-install"):
        ("setup:apt-install", "1", "0", "600", "--",
         "sudo", "apt-get", *APT_FLAGS, "install", "-y",
         "gcc", "gcc-multilib", "jq", "libseccomp-dev",
         "llvm", "musl-tools", "python3", "python3-yaml", "rpm",
         "softhsm2"),
    (PREVIEW, "setup:clang-snapshot-update"):
        ("setup:clang-snapshot-update", "1", "0", "600", "--",
         "sudo", "apt-get", *APT_FLAGS, "-S", None, "update"),
    (PREVIEW, "setup:clang-snapshot-install"):
        ("setup:clang-snapshot-install", "1", "0", "600", "--",
         "sudo", "apt-get", *APT_FLAGS, "-S", None,
         "install", "-y", "clang-18"),
    (PREVIEW, "setup:bpftool-apt"):
        ("setup:bpftool-apt", "1", "0", "600", "--",
         "sudo", "apt-get", *APT_FLAGS, "install", "-y",
         "linux-tools-generic"),
    (PREVIEW, "setup:cargo-about"):
        ("setup:cargo-about", "1", "0", "660", "--",
         "curl", *CURL_FLAGS, "-o", None, CARGO_ABOUT_URL),
    (PREVIEW, "setup:musl"):
        ("setup:musl", "1", "0", "660", "--",
         "curl", *CURL_FLAGS, "--connect-timeout", "20", "-o", None,
         MUSL_URL),
    (PREVIEW, "setup:musl-mirror"):
        ("setup:musl-mirror", "1", "0", "660", "--",
         "curl", *CURL_FLAGS, "-o", None, MUSL_MIRROR_URL),
}

# (label, workflow, job, old, new): textual mutant edits on the YAML;
# every one must break the extracted shape multiset.
MUTANTS = (
    ("apt timeout dropped", UPGRADE, "package-v072",
     "retry_fetch setup:apt-update 1 0 600 --",
     "retry_fetch setup:apt-update 1 0 0 --"),
    ("apt attempts raised", UPGRADE, "package-v072",
     "retry_fetch setup:apt-install 1 0 600 --",
     "retry_fetch setup:apt-install 3 30 600 --"),
    ("apt native retries dropped", UPGRADE, "package-v072",
     "retry_fetch setup:bpftool-apt 1 0 600 -- sudo apt-get "
     "-o Acquire::Retries=5",
     "retry_fetch setup:bpftool-apt 1 0 600 -- sudo apt-get"),
    ("curl total bound dropped", UPGRADE, "package-v072",
     "retry_fetch setup:cargo-about 1 0 660 -- curl "
     "-fsSL --retry 3 --max-time 300 --retry-max-time 600",
     "retry_fetch setup:cargo-about 1 0 660 -- curl "
     "-fsSL --retry 3 --max-time 300"),
    ("curl per-attempt bound dropped", UPGRADE, "package-v072",
     "retry_fetch setup:musl 1 0 660 -- curl "
     "-fsSL --retry 3 --max-time 300 --retry-max-time 600",
     "retry_fetch setup:musl 1 0 660 -- curl "
     "-fsSL --retry 3 --retry-max-time 600"),
    ("quoted command, timeout dropped", UPGRADE, "package-v072",
     "retry_fetch setup:apt-install 1 0 600 --",
     '"retry_fetch" setup:apt-install 1 0 0 --'),
    ("snapshot selector dropped", PREVIEW, "package",
     '-o Acquire::https::Timeout=300 -S "$UBUNTU_APT_SNAPSHOT" '
     "install -y clang-18",
     "-o Acquire::https::Timeout=300 install -y clang-18"),
    ("apt call deleted", PREVIEW, "package",
     "retry_fetch setup:apt-update 1 0 600 -- sudo apt-get "
     "-o Acquire::Retries=5 -o Acquire::http::Timeout=300 "
     "-o Acquire::https::Timeout=300 update\n",
     ""),
    ("unlisted call added", PREVIEW, "package",
     MUSL_MIRROR_URL + "\n",
     MUSL_MIRROR_URL + "\n          retry_fetch setup:evil 1 0 5 -- "
     "curl -fsSL https://example.invalid/e\n"),
    ("curl retries dropped", PREVIEW, "package",
     "retry_fetch setup:cargo-about 1 0 660 -- curl "
     "-fsSL --retry 3 --max-time 300 --retry-max-time 600",
     "retry_fetch setup:cargo-about 1 0 660 -- curl "
     "-fsSL --max-time 300 --retry-max-time 600"),
)


class WorkflowFetchShapeTests(unittest.TestCase):
    shfmt = None

    @classmethod
    def setUpClass(cls):
        go = shutil.which("go")
        if go is None:
            raise AssertionError(
                "go is required to build the pinned shfmt: refusing to skip")
        cls.work = Path(tempfile.mkdtemp(prefix="fetch-shapes-"))
        bindir = cls.work / "bin"
        bindir.mkdir()
        version = lint_fetch_placement.SHFMT_VERSION
        module = lint_fetch_placement.SHFMT_MODULE
        if not version.startswith("v"):
            raise AssertionError("shfmt pin lost its v prefix")
        env = {**os.environ, "GOBIN": str(bindir)}
        proc = subprocess.run(
            ["go", "install", f"{module}@{version}"],
            capture_output=True, text=True, env=env, cwd=cls.work,
            timeout=600)
        if proc.returncode != 0:
            raise AssertionError(
                f"go install {module}@{version} failed:\n{proc.stderr}")
        cls.shfmt = str(bindir / "shfmt")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def shapes(self, root, workflow, job):
        """The retry_fetch argv multiset for one job, via the checker."""
        checker = lint_fetch_placement.Checker(root, self.shfmt)
        spec = next(entry for entry in lint_fetch_placement.WORKFLOW_JOBS
                    if entry["workflow"] == workflow and entry["job"] == job)
        checker.check_workflow_job(workflow, job, spec["funcs"], spec)
        prefix = f"{workflow}:{job}#step"
        return sorted(argv for label, argv in checker.retry_calls
                      if label.startswith(prefix))

    def overlay(self, workflow, content):
        """A temp root with one workflow replaced (scripts copied along)."""
        root = Path(tempfile.mkdtemp(prefix="fetch-shapes-overlay-"))
        self.addCleanup(shutil.rmtree, root, True)
        for name in ("verify-discover-containers.sh", "fetch-retry.sh",
                     "cleanup-traps.sh", "prepared-dependency-tools.sh"):
            target = root / "scripts" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / "scripts" / name, target)
        for name in ("upgrade-cells.yml", "package-preview.yml"):
            target = root / ".github/workflows" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if f".github/workflows/{name}" == workflow:
                target.write_text(content)
            else:
                shutil.copyfile(ROOT / ".github/workflows" / name, target)
        return root

    def test_workflow_shapes_match(self):
        for workflow, job in ((UPGRADE, "package-v072"),
                              (PREVIEW, "package")):
            with self.subTest(workflow=workflow):
                want = sorted(argv for (key, _), argv in EXPECTED.items()
                              if key == workflow)
                self.assertEqual(self.shapes(ROOT, workflow, job), want)

    def test_quoted_spelling_still_matches(self):
        # Quote removal happens in the parser, so an equivalent
        # spelling extracts the identical shape: the pin is on
        # semantics (argv), not on bytes.
        source = (ROOT / UPGRADE).read_text()
        old = "retry_fetch setup:apt-update 1 0 600 --"
        self.assertEqual(source.count(old), 1, "anchor drifted")
        root = self.overlay(
            UPGRADE, source.replace(
                old, '"retry_fetch" setup:apt-update 1 0 600 --', 1))
        want = sorted(argv for (key, _), argv in EXPECTED.items()
                      if key == UPGRADE)
        self.assertEqual(self.shapes(root, UPGRADE, "package-v072"), want)

    def test_shape_mutants_break_the_multiset(self):
        for label, workflow, job, old, new in MUTANTS:
            with self.subTest(label=label):
                source = (ROOT / workflow).read_text()
                self.assertEqual(source.count(old), 1,
                                 f"mutant anchor drifted: {label}")
                root = self.overlay(
                    workflow, source.replace(old, new, 1))
                want = sorted(argv for (key, _), argv in EXPECTED.items()
                              if key == workflow)
                self.assertNotEqual(self.shapes(root, workflow, job), want,
                                    f"mutant survived: {label}")


if __name__ == "__main__":
    unittest.main()
