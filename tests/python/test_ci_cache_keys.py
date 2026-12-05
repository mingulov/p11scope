# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Tests for scripts/ci-cache-keys.py (v0.7.3 CI speed, piece 1).

The key components must be exactly what the inline workflow steps compute
today (so existing caches keep hitting), deterministic, and refusals on
any missing input: a guessed component would serve a foreign cache.
Run: python3 -I tests/python/test_ci_cache_keys.py -v
"""

import hashlib
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KEYS = runpy.run_path(str(ROOT / "scripts" / "ci-cache-keys.py"))

# Fixed dpkg output bytes and their pinned digest prefix. The digest is a
# literal, not computed here, so a change in the hashing breaks this test
# instead of following it.
SAMPLE_DPKG = (
    b"clang-18=1:18.1.3-1\n"
    b"gcc=4:14.2.0-1\n"
    b"gcc-multilib=4:14.2.0-1\n"
    b"libseccomp-dev=2.5.5-1\n"
    b"llvm=1:18.0-1\n"
)
SAMPLE_DIGEST = "217a01f047590a42"


class CacheKeyTests(unittest.TestCase):
    def test_the_package_list_is_pinned_in_order(self):
        self.assertEqual(
            KEYS["CC_PACKAGES"],
            ("clang-18", "gcc", "gcc-multilib", "libseccomp-dev", "llvm"),
        )

    def test_image_joins_os_and_version(self):
        self.assertEqual(
            KEYS["image_component"]({"ImageOS": "ubuntu", "ImageVersion": "26.04"}),
            "ubuntu-26.04",
        )

    def test_image_refuses_missing_or_blank_inputs(self):
        for env in (
            {},
            {"ImageOS": "ubuntu"},
            {"ImageVersion": "26.04"},
            {"ImageOS": " ", "ImageVersion": "26.04"},
            {"ImageOS": "ubuntu", "ImageVersion": ""},
        ):
            with self.subTest(env=env):
                with self.assertRaises(KEYS["CacheKeyError"]):
                    KEYS["image_component"](env)

    def test_cc_digest_matches_the_pinned_vector(self):
        self.assertEqual(KEYS["cc_digest"](SAMPLE_DPKG), SAMPLE_DIGEST)
        self.assertEqual(
            SAMPLE_DIGEST, hashlib.sha256(SAMPLE_DPKG).hexdigest()[:16]
        )

    def test_cc_digest_changes_when_any_version_changes(self):
        mutated = SAMPLE_DPKG.replace(b"gcc=4:14.2.0-1", b"gcc=4:14.2.0-2")
        self.assertNotEqual(KEYS["cc_digest"](mutated), SAMPLE_DIGEST)

    def test_cc_digest_changes_when_package_order_changes(self):
        lines = SAMPLE_DPKG.splitlines(keepends=True)
        reordered = b"".join([lines[1], lines[0], *lines[2:]])
        self.assertNotEqual(KEYS["cc_digest"](reordered), SAMPLE_DIGEST)

    def test_components_without_cc_print_only_image(self):
        pairs = KEYS["components"](
            False, {"ImageOS": "ubuntu", "ImageVersion": "26.04"}
        )
        self.assertEqual(pairs, [("image", "ubuntu-26.04")])

    def test_components_with_cc_uses_the_injected_query(self):
        pairs = KEYS["components"](
            True,
            {"ImageOS": "ubuntu", "ImageVersion": "26.04"},
            dpkg=lambda: SAMPLE_DPKG,
        )
        self.assertEqual(
            pairs, [("image", "ubuntu-26.04"), ("cc", SAMPLE_DIGEST)]
        )

    def test_cli_writes_github_output_lines(self):
        env = {
            "PATH": "/usr/bin:/bin",
            "ImageOS": "ubuntu",
            "ImageVersion": "26.04",
        }
        completed = subprocess.run(
            [sys.executable, "-I", "scripts/ci-cache-keys.py"],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "image=ubuntu-26.04\n")

    def test_cli_refuses_a_missing_runner_image(self):
        env = {"PATH": "/usr/bin:/bin", "ImageVersion": "26.04"}
        completed = subprocess.run(
            [sys.executable, "-I", "scripts/ci-cache-keys.py"],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertEqual(completed.stdout, "")
        self.assertIn("ImageOS", completed.stderr)

    def test_cli_rejects_unknown_arguments(self):
        completed = subprocess.run(
            [sys.executable, "-I", "scripts/ci-cache-keys.py", "--bogus"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(completed.returncode, 2)


if __name__ == "__main__":
    unittest.main()
