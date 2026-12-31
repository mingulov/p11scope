#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Bounded release jobs through the actual sealed driver and child shells."""

import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
ReleaseSealFixture = runpy.run_path(str(ROOT / "tests/fixtures/release-seal/fixture.py"))["ReleaseSealFixture"]


class ReleaseBuildJobsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="p11scope-build-jobs-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)

    def test_release_invalid_jobs_refuse_before_receipt_or_seal(self):
        invalid = [["--jobs", value] for value in (
            "", "0", "17", "01", "-1", "+2", "2.0", " 2", "2\n", "9" * 40,
        )]
        invalid += [["--jobs"], ["--jobs", "2", "--jobs", "3"]]
        for index, options in enumerate(invalid):
            with self.subTest(options=options):
                work = self.base / str(index)
                work.mkdir(mode=0o700)
                root = work / "receipt"
                environment = {**os.environ, "TMPDIR": str(work)}
                result = subprocess.run(["/bin/sh", str(ROOT / "scripts/build-release.sh"),
                                         *options, str(root)], env=environment,
                                        text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(list(work.iterdir()), [], result.stderr)

    def test_release_selection_survives_the_actual_seal_with_both_capture_modes(self):
        for jobs, mode in (("1", "full"), ("2", "p0"), ("16", "full")):
            with self.subTest(jobs=jobs, mode=mode):
                fixture = ReleaseSealFixture(self.base / jobs)
                run = fixture.run_to_sudo_probe(arguments=[
                    "--jobs", jobs, "--capture-mode", mode, str(fixture.root),
                ])
                self.assertEqual(run.output.returncode, 77, run.diagnostic())
                self.assertEqual(run.tripped(), "sudo\n", run.diagnostic())
                self.assertEqual(run.fact("build_jobs"), jobs, run.diagnostic())
                self.assertEqual(run.fact("capture_mode"), mode, run.diagnostic())
                self.assertNotIn("CARGO_BUILD_JOBS=", run.environment_dump.read_text())
                self.assertEqual(list(fixture.seal_parent.iterdir()), [])

    def test_release_omission_records_cargo_default_and_discards_inherited_jobs(self):
        fixture = ReleaseSealFixture(self.base / "default")
        run = fixture.run_to_sudo_probe({"CARGO_BUILD_JOBS": "11", "MAKEFLAGS": "-j11"})
        self.assertEqual(run.output.returncode, 77, run.diagnostic())
        self.assertEqual(run.fact("build_jobs"), "cargo-default", run.diagnostic())
        dumped = run.environment_dump.read_text()
        self.assertNotIn("CARGO_BUILD_JOBS=", dumped)
        self.assertNotIn("MAKEFLAGS=", dumped)

    def host_probe(self, name):
        fixture = ReleaseSealFixture(self.base / name)
        driver = fixture.repo / "scripts/build-release.sh"
        module = fixture.base / "provider.so"
        module.write_bytes(b"fixture provider placeholder\n")
        driver.write_text(driver.read_text().replace(
            "MODULE=/usr/lib/softhsm/libsofthsm2.so\n", "MODULE=" + shlex.quote(str(module)) + "\n", 1))
        # The only privileged boundary is replaced with an inert success.
        (fixture.fake_bin / "sudo").write_text("#!/bin/sh\nexit 0\n")
        shutil.copy2(ROOT / "scripts/product-build.sh", fixture.repo / "scripts/product-build.sh")
        for script in ("verify-canaries.sh", "verify-attach-e2e.sh"):
            (fixture.repo / "scripts" / script).write_text(
                "#!/bin/sh\nset -eu\n. scripts/product-build.sh\n"
                'p11scope_product_build prepared --release --target-dir "$P11SCOPE_RECEIPT_WORK/probe-target"\n')
        events = fixture.base / "build-events.jsonl"
        toolchain = fixture.base / "toolchain-binary"
        probe = ROOT / "tests/fixtures/release-build-jobs/host-cargo.py"
        probe_command = " ".join(shlex.quote(str(word)) for word in (sys.executable, "-I", probe, events))
        # Preserve the existing metadata/sysroot behavior, adding only the
        # otherwise external Cargo build boundary needed by this test.
        toolchain.write_text(toolchain.read_text().replace(
            'case "$*" in\n', 'case "$*" in\n"build "*) exec ' + probe_command + ' "$@" ;;\n', 1))
        for command in (["git", "-C", str(fixture.repo), "add", "-A"],
                        ["git", "-C", str(fixture.repo), "-c", "maintenance.auto=false", "-c", "gc.auto=0",
                         "-c", "user.email=fixture@example.invalid", "-c", "user.name=fixture",
                         "commit", "--quiet", "-m", "fixture: install harmless build children"]):
            result = fixture.command(command)
            self.assertEqual(result.returncode, 0, result.stderr)
        return fixture, events

    def test_actual_host_cargo_children_observe_selected_or_default_budget(self):
        for jobs in (None, "2", "16"):
            with self.subTest(jobs=jobs):
                fixture, events = self.host_probe(jobs or "default")
                options = [] if jobs is None else ["--jobs", jobs]
                run = fixture.run_to_sudo_probe(
                    {"CARGO_BUILD_JOBS": "11", "CARGO_MAKEFLAGS": "-j11", "MAKEFLAGS": "-j11", "NUM_JOBS": "11"},
                    arguments=[*options, str(fixture.root)])
                self.assertEqual(run.output.returncode, 77, run.diagnostic())
                self.assertTrue(events.exists(), run.diagnostic())
                children = [json.loads(row) for row in events.read_text().splitlines()]
                self.assertEqual(len(children), 3, children)
                self.assertEqual([row["build_jobs"] for row in children], [jobs] * 3)
                self.assertTrue(all(row["makeflags"] is None and row["cargo_makeflags"] is None
                                    and row["num_jobs"] is None for row in children), children)
                self.assertEqual(children[-1]["argv"][-4:],
                                 ["--target", "x86_64-unknown-linux-musl", "--bin", "p11scope"])
                self.assertEqual((run.root / "status").read_text(), "77\n")


if __name__ == "__main__":
    unittest.main()
