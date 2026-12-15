# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Inline-module `#[path]` resolution in the test-path enumerator.

`scripts/dev/enumerate-test-paths.py` must resolve a file-backed
`mod` declared inside an inline module the way rustc does: a
`#[path]` child of inline `mod cases { .. }` in `src/foo.rs` lives
under `src/foo/cases/`, a plain `mod helper;` there likewise, and
the `#[cfg(test)]` gate on the inline module makes its children
test-only. A non-inline `#[path]` child stays parent-relative
(`src/barloss.rs`, never the nested `src/bar/barloss.rs` shadow).
Legacy shadow files at the wrong locations must never be
enumerated instead of the real targets.

The script is copied into a scratch git tree (it enumerates at a
base SHA of its own repository root) and run against one commit.

Run: python3 -I tests/python/test_enumerate_test_paths.py -v
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/dev/enumerate-test-paths.py"


def git(root, *args):
    result = subprocess.run(
        ["git", "-c", "user.email=enumerate@test", "-c", "user.name=enumerate",
         "-C", str(root), *args],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"git {args} failed: {result.stderr}")
    return result.stdout.strip()


class EnumerateTestPathsTest(unittest.TestCase):
    def test_inline_children_resolve_nested_and_noninline_stays_parent_relative(self):
        root = Path(tempfile.mkdtemp(prefix="enumerate-test-paths-"))
        self.addCleanup(shutil.rmtree, root, True)
        dest = root / "scripts/dev/enumerate-test-paths.py"
        dest.parent.mkdir(parents=True)
        shutil.copyfile(SCRIPT, dest)

        files = {
            "src/foo.rs": (
                "#[cfg(test)]\n"
                "mod cases {\n"
                "    #[path = \"loss.rs\"]\n"
                "    mod loss;\n"
                "    mod helper;\n"
                "}\n"
                "mod prod {\n"
                "    #[path = \"shadow.rs\"]\n"
                "    mod shadow;\n"
                "}\n"
                "fn main() {}\n"
            ),
            "src/bar.rs": (
                "#[cfg(test)]\n"
                "#[path = \"barloss.rs\"]\n"
                "mod barloss;\n"
            ),
            # Real nested targets.
            "src/foo/cases/loss.rs": "pub fn loss() {}\n",
            "src/foo/cases/helper.rs": "pub fn helper() {}\n",
            "src/foo/prod/shadow.rs": "pub fn shadow() {}\n",
            "src/barloss.rs": "pub fn barloss() {}\n",
            # Legacy shadows rustc never selects for these declarations.
            "src/loss.rs": "pub fn legacy_loss() {}\n",
            "src/foo/helper.rs": "pub fn legacy_helper() {}\n",
            "src/shadow.rs": "pub fn legacy_shadow() {}\n",
            "src/bar/barloss.rs": "pub fn nested_shadow() {}\n",
        }
        for rel, body in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)

        git(root, "init", "-q", "-b", "main")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "fixture")
        base = git(root, "rev-parse", "HEAD")

        result = subprocess.run(
            ["python3", "-I", "scripts/dev/enumerate-test-paths.py", "--base", base],
            cwd=root, capture_output=True, text=True,
            env={**os.environ, "LC_ALL": "C"},
        )
        self.assertEqual(
            result.returncode, 0, f"enumerator failed:\n{result.stdout}\n{result.stderr}"
        )
        printed = {line.strip() for line in result.stdout.splitlines() if line.strip()}
        self.assertEqual(
            printed,
            {
                "src/foo/cases/loss.rs",
                "src/foo/cases/helper.rs",
                "src/barloss.rs",
            },
            f"unexpected enumeration:\n{result.stdout}\nstderr:\n{result.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
