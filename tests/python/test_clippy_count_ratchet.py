#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Contract for the clippy-count ratchet (v0.7.3 Task 1).

`scripts/dev/clippy-count-ratchet.py check --json <cargo clippy
--message-format=json output>` counts diagnostics per (lint, crate)
and fails when a count rises above its recorded ceiling. A lint
recorded at zero is denied: any hit fails. Counts aggregate over
files, so moving code between files of the same crate never trips
the gate. `flags` prints the `-W <lint>` arguments for the recorded
lint set, so CI enables exactly what the ratchet covers.

The fixtures are recorded clippy JSON lines; no cargo run is needed.

Run: python3 -I tests/python/test_clippy_count_ratchet.py -v
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "dev" / "clippy-count-ratchet.py"
SCHEMA = "p11scope-clippy-counts/1"

GIT = shutil.which("git")


def diagnostic(lint, crate="mycrate", version="0.1.0", source="path+file:///tmp/x",
               path="src/a.rs", line=10, column=5, message="a lint hit",
               level="warning"):
    return {
        "reason": "compiler-message",
        "package_id": f"{crate} {version} ({source})",
        "message": {
            "message": message,
            "code": {"code": lint, "explanation": None},
            "level": level,
            "spans": [{
                "file_name": path,
                "line_start": line,
                "line_end": line,
                "column_start": column,
                "column_end": column + 4,
                "is_primary": True,
            }],
            "children": [],
            "rendered": f"warning: {message}\n",
        },
    }


def write_json_lines(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")


def write_counts(path, entries):
    """Write a clippy-counts TOML with (lint, crate, max) entries."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("# fixture counts\n")
        handle.write(f'schema = "{SCHEMA}"\n')
        for lint, crate, maximum in entries:
            handle.write("\n[[count]]\n")
            handle.write(f"lint = {json.dumps(lint)}\n")
            handle.write(f"crate = {json.dumps(crate)}\n")
            handle.write(f"max = {maximum}\n")


def run_script(*args, cwd=ROOT):
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), *args],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def git(*args, cwd):
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": str(cwd),
    }
    return subprocess.run(
        [GIT, "-c", "init.defaultBranch=main",
         "-c", "user.name=ratchet-fixture",
         "-c", "user.email=ratchet-fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )


class ClippyCountRatchetTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="clippy-count-ratchet-"))
        self.addCleanup(shutil.rmtree, self.work, True)
        self.counts = self.work / "architecture" / "clippy-counts.toml"
        self.clippy_json = self.work / "clippy.json"

    def check(self, *extra):
        return run_script(
            "check", "--json", str(self.clippy_json),
            "--ratchet", str(self.counts),
            "--root", str(self.work), *extra)

    def violations_of(self, result):
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], "p11scope-clippy-counts-report/1")
        return report

    def test_count_going_up_fails(self):
        write_counts(self.counts, [("clippy::foo", "mycrate", 2)])
        write_json_lines(self.clippy_json, [
            diagnostic("clippy::foo", line=10),
            diagnostic("clippy::foo", line=20),
            diagnostic("clippy::foo", line=30),
        ])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = self.violations_of(result)
        self.assertFalse(report["ok"])
        self.assertEqual(
            [(item["type"], item["lint"], item["crate"])
             for item in report["violations"]],
            [("increased", "clippy::foo", "mycrate")],
        )

    def test_new_lint_at_zero_passes(self):
        write_counts(self.counts, [("clippy::bar", "mycrate", 0)])
        write_json_lines(self.clippy_json, [
            diagnostic("clippy::other", line=10),
        ])
        write_counts(self.counts, [
            ("clippy::bar", "mycrate", 0),
            ("clippy::other", "mycrate", 1),
        ])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_hit_on_a_zero_record_is_denied(self):
        write_counts(self.counts, [("clippy::bar", "mycrate", 0)])
        write_json_lines(self.clippy_json, [
            diagnostic("clippy::bar", line=10),
        ])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = self.violations_of(result)
        self.assertEqual(
            [(item["type"], item["lint"], item["crate"])
             for item in report["violations"]],
            [("denied", "clippy::bar", "mycrate")],
        )

    def test_moving_a_hit_between_files_of_one_crate_passes(self):
        write_counts(self.counts, [("clippy::foo", "mycrate", 2)])
        write_json_lines(self.clippy_json, [
            diagnostic("clippy::foo", path="src/old.rs", line=10),
            diagnostic("clippy::foo", path="src/old.rs", line=20),
        ])
        before = self.check()
        self.assertEqual(before.returncode, 0, before.stdout + before.stderr)
        write_json_lines(self.clippy_json, [
            diagnostic("clippy::foo", path="src/old.rs", line=10),
            diagnostic("clippy::foo", path="src/new_child.rs", line=5),
        ])
        after = self.check()
        self.assertEqual(after.returncode, 0, after.stdout + after.stderr)

    def test_duplicate_diagnostics_count_once(self):
        # The lib target is compiled twice under --all-targets (normal
        # and test), so the same site can arrive twice.
        write_counts(self.counts, [("clippy::foo", "mycrate", 1)])
        hit = diagnostic("clippy::foo", line=10)
        write_json_lines(self.clippy_json, [hit, dict(hit)])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unrecorded_lint_fails(self):
        write_counts(self.counts, [("clippy::foo", "mycrate", 5)])
        write_json_lines(self.clippy_json, [
            diagnostic("clippy::surprise", line=10),
        ])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = self.violations_of(result)
        self.assertEqual(
            [(item["type"], item["lint"], item["crate"])
             for item in report["violations"]],
            [("unrecorded", "clippy::surprise", "mycrate")],
        )

    def test_counts_are_per_crate(self):
        write_counts(self.counts, [
            ("clippy::foo", "mycrate", 1),
            ("clippy::foo", "other", 1),
        ])
        write_json_lines(self.clippy_json, [
            diagnostic("clippy::foo", crate="mycrate", line=10),
            diagnostic("clippy::foo", crate="mycrate", line=20),
            diagnostic("clippy::foo", crate="other", line=10),
        ])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = self.violations_of(result)
        self.assertEqual(
            [(item["type"], item["lint"], item["crate"])
             for item in report["violations"]],
            [("increased", "clippy::foo", "mycrate")],
        )

    def test_non_json_stdout_lines_are_ignored(self):
        write_counts(self.counts, [("clippy::foo", "mycrate", 1)])
        with self.clippy_json.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write("prepare-dependencies: reconstructed 3 trees\n")
            handle.write(json.dumps(diagnostic("clippy::foo", line=10)))
            handle.write("\n")
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_non_diagnostic_records_are_ignored(self):
        write_counts(self.counts, [])
        write_json_lines(self.clippy_json, [
            {"reason": "compiler-artifact",
             "package_id": "mycrate 0.1.0 (path+file:///tmp/x)",
             "target": {"name": "mycrate"}},
            {"reason": "build-finished", "success": True},
            {"reason": "compiler-message",
             "package_id": "mycrate 0.1.0 (path+file:///tmp/x)",
             "message": {"message": "note", "code": None, "level": "note",
                         "spans": [], "children": []}},
        ])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_registry_package_ids_resolve_to_crate_names(self):
        write_counts(self.counts, [("clippy::foo", "serde", 1)])
        record = diagnostic("clippy::foo", line=10)
        record["package_id"] = (
            "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.219")
        write_json_lines(self.clippy_json, [record])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_flags_lists_the_recorded_lint_set(self):
        write_counts(self.counts, [
            ("clippy::foo", "mycrate", 2),
            ("clippy::bar", "mycrate", 0),
            ("clippy::foo", "other", 1),
        ])
        result = run_script("flags", "--ratchet", str(self.counts))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.split(),
            ["-W", "clippy::bar", "-W", "clippy::foo"],
        )

    @unittest.skipUnless(GIT, "git is required for the history fixtures")
    def test_raised_count_in_the_toml_fails_check(self):
        self.assertEqual(git("init", cwd=self.work).returncode, 0)
        write_counts(self.counts, [("clippy::foo", "mycrate", 2)])
        write_json_lines(self.clippy_json, [
            diagnostic("clippy::foo", line=10),
        ])
        self.assertEqual(git("add", "-A", cwd=self.work).returncode, 0)
        self.assertEqual(git("commit", "-m", "baseline", cwd=self.work).returncode, 0)
        committed = self.check()
        self.assertEqual(committed.returncode, 0,
                         committed.stdout + committed.stderr)
        write_counts(self.counts, [("clippy::foo", "mycrate", 3)])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = self.violations_of(result)
        self.assertEqual(
            [(item["type"], item["lint"], item["crate"])
             for item in report["violations"]],
            [("raised", "clippy::foo", "mycrate")],
        )

    def test_missing_counts_file_is_a_usage_error(self):
        write_json_lines(self.clippy_json, [])
        result = self.check()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
