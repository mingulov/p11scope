#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Contract for the file-size ratchet (v0.7.3 Task 1).

`scripts/dev/size-ratchet.py check` exits 0 when every recorded file is
at or below its recorded line count and no unrecorded in-scope file is
over 1,000 lines; otherwise it exits 1 with a typed JSON violation
list. `lower` rewrites recorded counts after a split and may only move
them down (or drop entries for files that left the ratchet's scope).

Scope: every tracked-looking `*.rs` file under the root except the
named out-of-scope trees (`crates/ebpf`, `crates/ebpf-common`, `spike/`,
`examples/`) and build/vendored output (`target/`, `third-party/`).

Run: python3 -I tests/python/test_size_ratchet.py -v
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
SCRIPT = ROOT / "scripts" / "dev" / "size-ratchet.py"
SCHEMA = "p11scope-size-ratchet/1"

GIT = shutil.which("git")


def write_lines(path, count, trailing_newline=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for number in range(1, count + 1):
            handle.write(f"// line {number}")
            if trailing_newline or number < count:
                handle.write("\n")


def write_ratchet(path, entries):
    """Write a size-ratchet TOML with (path, max_lines) entries."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("# fixture ratchet\n")
        handle.write(f'schema = "{SCHEMA}"\n')
        for rel, maximum in entries:
            handle.write("\n[[file]]\n")
            handle.write(f"path = {json.dumps(rel)}\n")
            handle.write(f"max_lines = {maximum}\n")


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


class SizeRatchetTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="size-ratchet-"))
        self.addCleanup(shutil.rmtree, self.work, True)
        self.src = self.work / "src"
        self.ratchet = self.work / "architecture" / "size-ratchet.toml"

    def check(self, *extra):
        return run_script(
            "check", "--root", str(self.work),
            "--ratchet", str(self.ratchet), *extra)

    def lower(self, *extra):
        return run_script(
            "lower", "--root", str(self.work),
            "--ratchet", str(self.ratchet), *extra)

    def test_grown_file_fails(self):
        write_lines(self.src / "a.rs", 100)
        write_ratchet(self.ratchet, [("src/a.rs", 50)])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["ok"])
        self.assertEqual(
            [(item["type"], item["path"]) for item in report["violations"]],
            [("grown", "src/a.rs")],
        )

    def test_new_1001_line_file_fails(self):
        write_lines(self.src / "new.rs", 1001)
        write_ratchet(self.ratchet, [])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(
            [(item["type"], item["path"]) for item in report["violations"]],
            [("new-over-limit", "src/new.rs")],
        )

    def test_new_1000_line_file_passes(self):
        write_lines(self.src / "edge.rs", 1000)
        write_ratchet(self.ratchet, [])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_shrunk_file_passes_and_lower_records_it(self):
        write_lines(self.src / "parent.rs", 1200)
        write_ratchet(self.ratchet, [("src/parent.rs", 5000)])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lowered = self.lower()
        self.assertEqual(lowered.returncode, 0, lowered.stderr)
        text = self.ratchet.read_text(encoding="utf-8")
        self.assertIn("max_lines = 1200", text)
        self.assertNotIn("max_lines = 5000", text)
        again = self.check()
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)

    def test_lower_drops_entries_at_or_below_the_limit(self):
        write_lines(self.src / "small.rs", 800)
        write_ratchet(self.ratchet, [("src/small.rs", 5000)])
        lowered = self.lower()
        self.assertEqual(lowered.returncode, 0, lowered.stderr)
        text = self.ratchet.read_text(encoding="utf-8")
        self.assertNotIn("small.rs", text)
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_lower_never_raises_a_count(self):
        write_lines(self.src / "grown.rs", 200)
        write_ratchet(self.ratchet, [("src/grown.rs", 100)])
        lowered = self.lower()
        self.assertEqual(lowered.returncode, 0, lowered.stderr)
        text = self.ratchet.read_text(encoding="utf-8")
        self.assertIn("max_lines = 100", text)
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)

    @unittest.skipUnless(GIT, "git is required for the history fixtures")
    def test_raised_count_in_the_toml_fails_check(self):
        self.assertEqual(git("init", cwd=self.work).returncode, 0)
        write_lines(self.src / "a.rs", 100)
        write_ratchet(self.ratchet, [("src/a.rs", 100)])
        self.assertEqual(git("add", "-A", cwd=self.work).returncode, 0)
        self.assertEqual(git("commit", "-m", "baseline", cwd=self.work).returncode, 0)
        committed = self.check()
        self.assertEqual(committed.returncode, 0,
                         committed.stdout + committed.stderr)
        write_ratchet(self.ratchet, [("src/a.rs", 200)])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(
            [(item["type"], item["path"]) for item in report["violations"]],
            [("raised", "src/a.rs")],
        )

    @unittest.skipUnless(GIT, "git is required for the history fixtures")
    def test_new_record_over_the_limit_fails_check(self):
        self.assertEqual(git("init", cwd=self.work).returncode, 0)
        write_lines(self.src / "big.rs", 5000)
        write_ratchet(self.ratchet, [])
        self.assertEqual(git("add", "-A", cwd=self.work).returncode, 0)
        self.assertEqual(git("commit", "-m", "baseline", cwd=self.work).returncode, 0)
        # Recording the file instead of splitting it must not silence
        # the new-over-limit failure.
        write_ratchet(self.ratchet, [("src/big.rs", 5000)])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(
            [(item["type"], item["path"]) for item in report["violations"]],
            [("over-recorded", "src/big.rs")],
        )

    def test_missing_recorded_file_fails_and_lower_drops_it(self):
        write_ratchet(self.ratchet, [("src/gone.rs", 5000)])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(
            [(item["type"], item["path"]) for item in report["violations"]],
            [("missing", "src/gone.rs")],
        )
        lowered = self.lower()
        self.assertEqual(lowered.returncode, 0, lowered.stderr)
        self.assertNotIn("gone.rs", self.ratchet.read_text(encoding="utf-8"))
        again = self.check()
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)

    def test_out_of_scope_trees_are_ignored(self):
        write_lines(self.work / "spike" / "lab.rs", 5000)
        write_lines(self.work / "examples" / "demo.rs", 5000)
        write_lines(self.work / "crates" / "ebpf" / "prog.rs", 5000)
        write_lines(self.work / "target" / "debug" / "gen.rs", 5000)
        write_lines(self.work / "third-party" / "src" / "vendored.rs", 5000)
        write_ratchet(self.ratchet, [])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_line_count_matches_wc_on_a_bare_final_line(self):
        # wc -l counts newline bytes, so a file without a trailing
        # newline has one fewer line than its visual row count.
        target = self.src / "bare.rs"
        write_lines(target, 3, trailing_newline=False)
        raw = target.read_bytes()
        self.assertEqual(raw.count(b"\n"), 2)
        write_ratchet(self.ratchet, [("src/bare.rs", 2)])
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unreadable_file_fails_once(self):
        target = self.src / "broken.rs"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(self.work / "does-not-exist.rs")
        write_ratchet(self.ratchet, [("src/broken.rs", 5000)])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(
            [(item["type"], item["path"]) for item in report["violations"]],
            [("unreadable", "src/broken.rs")],
        )

    def test_report_is_typed_json(self):
        write_lines(self.src / "a.rs", 100)
        write_ratchet(self.ratchet, [("src/a.rs", 50)])
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], "p11scope-size-ratchet-report/1")
        self.assertIn("ok", report)
        self.assertIn("violations", report)
        for item in report["violations"]:
            self.assertIn("type", item)
            self.assertIn("path", item)

    def test_missing_ratchet_file_is_a_usage_error(self):
        result = self.check()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
