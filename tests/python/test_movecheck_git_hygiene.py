#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""One Git-hygiene guard for every movecheck proof path: replacement
objects, grafts, refs/replace/* and shallow history are all refused,
and each shell entry point invokes the guard first."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "scripts/ci/movecheck-git-hygiene.py"


class GitHygieneTests(unittest.TestCase):
    def git(self, root, *args, **kwargs):
        return subprocess.check_output(["git", "-C", str(root), *args],
                                       text=True, **kwargs).strip()

    def repo(self, path):
        root = path / "repo"
        root.mkdir()
        self.git(root, "init", "-qb", "work")
        self.git(root, "config", "user.name", "test")
        self.git(root, "config", "user.email", "test@example.invalid")
        self.git(root, "config", "commit.gpgsign", "false")
        (root / "a").write_text("a\n")
        self.git(root, "add", "a")
        self.git(root, "commit", "-qm", "first")
        first = self.git(root, "rev-parse", "HEAD")
        (root / "b").write_text("b\n")
        self.git(root, "add", "b")
        self.git(root, "commit", "-qm", "second")
        second = self.git(root, "rev-parse", "HEAD")
        return root, first, second

    def guard(self, root, **env_overrides):
        env = dict(os.environ)
        env["GIT_NO_REPLACE_OBJECTS"] = "1"
        for key, value in env_overrides.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        return subprocess.run([sys.executable, "-I", str(GUARD), str(root)],
                              capture_output=True, text=True, env=env)

    def test_clean_repo_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            root, _, _ = self.repo(Path(temp))
            proc = self.guard(root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("ok", proc.stdout)

    def test_graft_file_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, first, second = self.repo(path)
            (root / ".git/info/grafts").write_text(f"{second} {first}\n")
            proc = self.guard(root)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("grafts", proc.stderr)

    def test_graft_environment_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, _, _ = self.repo(path)
            grafts = path / "grafts"
            grafts.write_text("")
            proc = self.guard(root, GIT_GRAFT_FILE=str(grafts))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("GIT_GRAFT_FILE", proc.stderr)

    def test_replace_ref_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root, first, second = self.repo(Path(temp))
            self.git(root, "update-ref", f"refs/replace/{first}", second)
            proc = self.guard(root)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("refs/replace", proc.stderr)

    def test_shallow_clone_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, _, _ = self.repo(path)
            shallow = path / "shallow"
            subprocess.run(["git", "clone", "--depth", "1",
                            f"file://{root}", str(shallow)],
                           capture_output=True, text=True, check=True)
            proc = self.guard(shallow)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("shallow", proc.stderr)

    def test_caller_must_disable_replacements_first(self):
        with tempfile.TemporaryDirectory() as temp:
            root, _, _ = self.repo(Path(temp))
            proc = self.guard(root, GIT_NO_REPLACE_OBJECTS=None)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("not disabled", proc.stderr)

    def test_historical_shell_path_refuses_grafts_first(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            grafts = path / "grafts"
            grafts.write_text("")
            env = dict(os.environ)
            env["GIT_GRAFT_FILE"] = str(grafts)
            env["TMPDIR"] = str(path)
            proc = subprocess.run(["sh", "scripts/ci/split-proof.sh",
                                   "movecheck"],
                                  cwd=ROOT, capture_output=True, text=True,
                                  env=env, timeout=120)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("grafted", proc.stderr)
            self.assertNotIn("range base=", proc.stdout + proc.stderr)

    def test_forward_entry_refuses_grafts(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, _, _ = self.repo(path)
            grafts = path / "grafts"
            grafts.write_text("")
            env = dict(os.environ, GIT_GRAFT_FILE=str(grafts))
            proc = subprocess.run(
                [sys.executable, "-I",
                 str(ROOT / "scripts/ci/movecheck-forward.py"),
                 "0" * 40, "--census"],
                cwd=root, capture_output=True, text=True, env=env,
                timeout=120)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("grafted", proc.stderr)

    def test_advisory_entry_refuses_grafts(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, first, second = self.repo(path)
            grafts = path / "grafts"
            grafts.write_text("")
            env = dict(os.environ, GIT_GRAFT_FILE=str(grafts))
            proc = subprocess.run(
                [sys.executable, "-I",
                 str(ROOT / "scripts/ci/movecheck-advisory.py"),
                 "--before", first, "--after", second],
                cwd=root, capture_output=True, text=True, env=env,
                timeout=120)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("grafted", proc.stderr)


if __name__ == "__main__":
    unittest.main()
