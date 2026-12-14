#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Scan boundary of the scopekit-identity caller inventory.

`check-callers.py` must inventory every workspace tree including
sibling `crates/shared/<crate>` crates; only its own crate directory
is excluded from self-inventory. A duplicate device conversion
landing in a sibling crate must be a missing-row failure, never a
blind spot (the pre-fix3 `startswith("crates/shared/")` exclusion
ignored it with exit 0). Boundaries are component-compared exact
paths: same-prefix siblings stay visible, and every scanned sibling
tree must exactly equal a member enumerated from the root Cargo.toml
`[workspace] members` list.
"""
import contextlib
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = (
    ROOT / "crates/shared/scopekit-identity/scripts/check-callers.py"
)

DUPLICATE_SNIPPET = (
    "pub fn duplicate_kernel_decode(dev: u64) -> (u64, u64) {\n"
    "    ((dev >> 20) & 0xfff, dev & 0xfffff)\n"
    "}\n"
)

MINIMAL_CALLERS = """# Minimal inventory: no rows, so any record is a missing row.
## Site inventory

| site | symbol | kind | target | disposition | notes |
|---|---|---|---|---|---|

## Test blankets

| glob | disposition | notes |
|---|---|---|
"""

MINIMAL_MIRRORS = 'schema = 1\ncrate = "scopekit-identity"\nmirrors = []\n'
MINIMAL_FRAGMENTS = 'schema = 1\ncrate = "scopekit-identity"\nfragments = []\n'
MINIMAL_MANIFEST = """\
[workspace]
members = [
    "crates/shared/scopekit-identity",
    "crates/shared/scopekit-procfs",
    "crates/shared/scopekit-identity2",
]
"""


def checker_module():
    spec = importlib.util.spec_from_file_location("identity_check_callers", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_root(base, sibling=None, manifest=MINIMAL_MANIFEST):
    """Minimal tree: own-crate inventory shell, a workspace manifest
    enumerating the members, a deep innocent non-shared file (so
    shared-collection mutants diverge in-suite), plus one planted
    file."""
    (base / "Cargo.toml").write_text(manifest)
    deep = base / "src/deep/nested/innocent.rs"
    deep.parent.mkdir(parents=True, exist_ok=True)
    deep.write_text("pub fn nothing() -> u64 {\n    7\n}\n")
    lane = base / "crates/shared/scopekit-identity"
    (lane / "src").mkdir(parents=True)
    (lane / "CALLERS.md").write_text(MINIMAL_CALLERS)
    (lane / "MIRRORS.toml").write_text(MINIMAL_MIRRORS)
    (lane / "MIRRORS.fragments.toml").write_text(MINIMAL_FRAGMENTS)
    (lane / "src/lib.rs").write_text("")
    (base / "src").mkdir(exist_ok=True)
    (base / "tests").mkdir(exist_ok=True)
    if sibling is not None:
        name, rel, text = sibling
        target = base / "crates/shared" / name / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return base


class ScanBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = checker_module()

    def test_include_exclude_predicate(self):
        cc = self.cc
        self.assertFalse(cc.is_scanned_path("crates/shared/scopekit-identity/src/dev.rs"))
        self.assertFalse(cc.is_scanned_path("crates/shared/scopekit-identity/tests/x.rs"))
        self.assertFalse(cc.is_scanned_path("crates/shared/scopekit-identity"))
        self.assertFalse(cc.is_scanned_path("crates/shared/scopekit-identity/build.rs"))
        self.assertTrue(cc.is_scanned_path("crates/shared/scopekit-procfs/src/maps.rs"))
        self.assertTrue(cc.is_scanned_path("crates/shared/scopekit-identity2/src/x.rs"))
        self.assertTrue(cc.is_scanned_path("crates/shared/scopekit-identity2/build.rs"))
        self.assertTrue(cc.is_scanned_path("crates/shared/other/src/y.rs"))
        self.assertTrue(cc.is_scanned_path("src/discovery/identity.rs"))
        self.assertTrue(cc.is_scanned_path("crates/manifest/src/maps.rs"))
        self.assertTrue(cc.is_scanned_path("tests/identity_guards.rs"))

    def test_planted_sibling_conversion_is_red(self):
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", DUPLICATE_SNIPPET),
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 1, stdout.getvalue() + stderr.getvalue())
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:2 "
                "(duplicate_kernel_decode, kdev-decode-arith)",
                stderr.getvalue(),
            )
            self.assertIn("shared crates scanned: scopekit-procfs", stdout.getvalue())
            self.assertNotIn(
                "unlisted shared tree",
                stderr.getvalue(),
                "the planted sibling is a listed member: red must come "
                "from the missing row, not membership",
            )

    def test_empty_tree_stays_green(self):
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(Path(work))
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 0, stdout.getvalue() + stderr.getvalue())
            self.assertIn("shared crates scanned: (none)", stdout.getvalue())

    def test_planted_same_prefix_sibling_is_red(self):
        # A sibling whose name merely starts with the lane crate name
        # must still be scanned: component comparison has no trailing
        # slash to lose, unlike the old string-prefix boundary.
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-identity2", "src/x.rs", DUPLICATE_SNIPPET),
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 1, stdout.getvalue() + stderr.getvalue())
            self.assertIn(
                "missing row: crates/shared/scopekit-identity2/src/x.rs:2 "
                "(duplicate_kernel_decode, kdev-decode-arith)",
                stderr.getvalue(),
            )
            self.assertIn("shared crates scanned: scopekit-identity2", stdout.getvalue())
            self.assertNotIn(
                "unlisted shared tree",
                stderr.getvalue(),
                "the planted sibling is a listed member: red must come "
                "from the missing row, not membership",
            )

    def test_loose_file_under_shared_is_a_record_not_a_crate(self):
        # A conversion in a loose .rs file directly under
        # crates/shared/ is scanned (missing row), but it names no
        # crate tree, so no unlisted-tree problem may appear. Pins
        # the len(parts) > 3 crate-name clause.
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(Path(work))
            loose = root / "crates/shared/loose.rs"
            loose.write_text(DUPLICATE_SNIPPET)
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 1, stdout.getvalue() + stderr.getvalue())
            self.assertIn(
                "missing row: crates/shared/loose.rs:2 "
                "(duplicate_kernel_decode, kdev-decode-arith)",
                stderr.getvalue(),
            )
            self.assertNotIn("unlisted shared tree", stderr.getvalue())

    def test_crate_root_file_names_its_crate(self):
        # Four-component shape: a file directly in a listed crate
        # root still derives exactly that crate (green, named).
        innocent = "pub fn nothing() -> u64 {\n    7\n}\n"
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "build.rs", innocent),
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 0, stdout.getvalue() + stderr.getvalue())
            self.assertEqual(stderr.getvalue(), "")
            self.assertIn("shared crates scanned: scopekit-procfs", stdout.getvalue())

    def test_unlisted_crate_root_file_is_red(self):
        # Same four-component shape, unlisted: exit 1 with the exact
        # unlisted-tree refusal and no missing-row masking (innocent
        # file). Kills upward bound mutants (`> 3` -> `> 4`/`>= 5`),
        # which would drop the root file from the crate set.
        manifest = (
            '[workspace]\nmembers = ["crates/shared/scopekit-identity"]\n'
        )
        innocent = "pub fn nothing() -> u64 {\n    7\n}\n"
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "build.rs", innocent),
                manifest=manifest,
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 1, stdout.getvalue() + stderr.getvalue())
            self.assertIn(
                "unlisted shared tree: crates/shared/scopekit-procfs",
                stderr.getvalue(),
            )
            self.assertNotIn("missing row", stderr.getvalue())

    def test_shared_collection_truth_table(self):
        # Direct pin of the crate-name derivation over every depth
        # shape: loose file -> no crate; crate-root file -> its
        # crate; nested file -> its crate; deep non-shared file -> no
        # crate; own-crate files never scanned.
        innocent = "pub fn nothing() -> u64 {\n    7\n}\n"
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(Path(work))
            (root / "crates/shared/loose.rs").write_text(innocent)
            (root / "crates/shared/foo/build.rs").parent.mkdir(parents=True)
            (root / "crates/shared/foo/build.rs").write_text(innocent)
            (root / "crates/shared/foo/src/lib.rs").parent.mkdir(parents=True)
            (root / "crates/shared/foo/src/lib.rs").write_text(innocent)
            files, shared = self.cc.iter_rs_files(root)
            self.assertEqual(shared, ["foo"])
            self.assertIn("crates/shared/loose.rs", files)
            self.assertIn("crates/shared/foo/build.rs", files)
            self.assertIn("crates/shared/foo/src/lib.rs", files)
            self.assertIn("src/deep/nested/innocent.rs", files)
            self.assertFalse(
                any(f.startswith("crates/shared/scopekit-identity/") for f in files),
                "own-crate files must never be scanned",
            )

    def test_unlisted_shared_tree_is_red(self):
        # A scanned sibling tree that no workspace member enumerates
        # (exact path) is either mid-join or sneaked: both red.
        manifest = (
            '[workspace]\nmembers = ["crates/shared/scopekit-identity"]\n'
        )
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", DUPLICATE_SNIPPET),
                manifest=manifest,
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 1, stdout.getvalue() + stderr.getvalue())
            self.assertIn("unlisted shared tree: crates/shared/scopekit-procfs", stderr.getvalue())

    def test_listed_sibling_without_hits_stays_green(self):
        # Happy path twin: a scanned, workspace-listed sibling with no
        # conversion hit is fully green with empty stderr, and the
        # derived scanned set names it exactly.
        innocent = "pub fn nothing() -> u64 {\n    7\n}\n"
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", innocent),
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 0, stdout.getvalue() + stderr.getvalue())
            self.assertEqual(stderr.getvalue(), "")
            self.assertIn("shared crates scanned: scopekit-procfs", stdout.getvalue())

    def test_prefix_neighbour_member_does_not_authorize(self):
        # Exactness: a manifest member that is merely a string prefix
        # of the scanned tree (`crates/shared/scopekit` vs
        # `crates/shared/scopekit-procfs`) must NOT authorize it. The
        # planted file is innocent so no missing row can mask the
        # membership verdict.
        manifest = (
            '[workspace]\nmembers = ["crates/shared/scopekit-identity", '
            '"crates/shared/scopekit"]\n'
        )
        innocent = "pub fn nothing() -> u64 {\n    7\n}\n"
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", innocent),
                manifest=manifest,
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 1, stdout.getvalue() + stderr.getvalue())
            self.assertIn(
                "unlisted shared tree: crates/shared/scopekit-procfs",
                stderr.getvalue(),
            )
            self.assertNotIn("missing row", stderr.getvalue())

    def test_long_prefix_member_does_not_authorize(self):
        # Reverse direction: the scanned tree is a string prefix of a
        # listed member (`crates/shared/scopekit-procfs` scanned while
        # only `crates/shared/scopekit-procfs-extra` is listed). Must
        # still red as unlisted. Innocent file so no missing row can
        # mask the membership verdict.
        manifest = (
            '[workspace]\nmembers = ["crates/shared/scopekit-identity", '
            '"crates/shared/scopekit-procfs-extra"]\n'
        )
        innocent = "pub fn nothing() -> u64 {\n    7\n}\n"
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", innocent),
                manifest=manifest,
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = self.cc.main(["--root", str(root)])
            self.assertEqual(rc, 1, stdout.getvalue() + stderr.getvalue())
            self.assertIn(
                "unlisted shared tree: crates/shared/scopekit-procfs",
                stderr.getvalue(),
            )
            self.assertNotIn("missing row", stderr.getvalue())

    def test_workspace_members_pinned_exactly(self):
        # Direct pin of the enumeration: exact set equality on the
        # fixture manifest, glob entries skipped, absent manifest and
        # absent list yielding the empty set.
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = fixture_root(Path(work))
            self.assertEqual(
                self.cc.workspace_members(root),
                {
                    PurePosixPath("crates/shared/scopekit-identity"),
                    PurePosixPath("crates/shared/scopekit-procfs"),
                    PurePosixPath("crates/shared/scopekit-identity2"),
                },
            )
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            root = Path(work)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/*", "src", 7]\n'
            )
            # Glob and non-string entries skipped; foreign members
            # enumerate but can never authorize (exact equality).
            self.assertEqual(
                self.cc.workspace_members(root), {PurePosixPath("src")}
            )
        with tempfile.TemporaryDirectory(prefix="identity-boundary-") as work:
            self.assertEqual(self.cc.workspace_members(Path(work)), set())

    def test_listed_shared_tree_truth_table(self):
        # The membership predicate is exact Path equality in both
        # directions: only the identical path authorizes, in either
        # prefix direction or absence it refuses.
        members = {
            PurePosixPath("crates/shared/scopekit-identity"),
            PurePosixPath("crates/shared/scopekit-procfs"),
        }
        listed = self.cc.is_listed_shared_tree
        # Exact member authorizes.
        self.assertTrue(listed("crates/shared/scopekit-procfs", members))
        # Absent member refuses.
        self.assertFalse(listed("crates/shared/scopekit-other", members))
        # Short-direction prefix: the member is a string prefix of the
        # scanned tree. Refuses.
        self.assertFalse(
            listed("crates/shared/scopekit-procfs", {PurePosixPath("crates/shared/scopekit")})
        )
        # Long-direction prefix: the scanned tree is a string prefix
        # of the member. Refuses.
        self.assertFalse(
            listed(
                "crates/shared/scopekit-procfs",
                {PurePosixPath("crates/shared/scopekit-procfs-extra")},
            )
        )

    def test_real_manifest_stays_in_static_subset(self):
        # The checker parses `[workspace] members` statically instead
        # of querying cargo metadata. That is sound only while the
        # real manifest stays inside the fail-closed subset this
        # pins: every entry a string, no globs, no `./` or trailing
        # slash, every entry an existing directory, and enumeration
        # skipping nothing. If the workspace ever outgrows this
        # shape, this test reds and forces the cargo-metadata
        # upgrade conversation instead of silently diverging.
        import tomllib

        manifest_path = ROOT / "Cargo.toml"
        with open(manifest_path, "rb") as handle:
            data = tomllib.load(handle)
        entries = data["workspace"]["members"]
        self.assertIsInstance(entries, list)
        self.assertGreater(len(entries), 0)
        for entry in entries:
            self.assertIsInstance(entry, str)
            self.assertNotIn("*", entry)
            self.assertFalse(entry.startswith("./"))
            self.assertFalse(entry.endswith("/"))
            self.assertTrue(
                (ROOT / entry).is_dir(), f"member dir missing: {entry}"
            )
        self.assertEqual(
            self.cc.workspace_members(ROOT),
            {PurePosixPath(entry) for entry in entries},
            "enumeration must skip nothing on the real manifest",
        )


if __name__ == "__main__":
    unittest.main()
