#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Scan boundary of the scopekit-identity caller inventory.

`check-callers.py` must inventory every workspace tree including
sibling `crates/shared/<crate>` crates; only its own crate directory
is excluded from self-inventory. A duplicate device conversion
landing in a sibling crate must be a missing-row failure, never a
blind spot (the pre-fix3 `startswith("crates/shared/")` exclusion
ignored it with exit 0). Boundaries are exact `pathlib` Path
equality: same-prefix siblings stay visible, and every scanned
sibling tree must exactly equal a workspace member enumerated from
the root Cargo.toml `[workspace] members` list. `libc` conversions
are resolved through each file's own imports (single, grouped,
nested, renamed, glob): bare and module-alias calls are records,
anything else qualified is suspect for review, and any unresolvable
`libc` import form is a typed refusal.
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


def fixture_root(base, sibling=None, manifest=MINIMAL_MANIFEST, extra_files=None):
    """Minimal tree: own-crate inventory shell, a workspace manifest
    enumerating the members, a deep innocent non-shared file (so
    shared-collection mutants diverge in-suite), plus one planted
    file and any extra {relpath: text} files."""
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
    for rel, text in (extra_files or {}).items():
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return base


def run_checker(cc, root):
    """(rc, stdout, stderr) for the checker on a fixture root."""
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        rc = cc.main(["--root", str(root)])
    return rc, stdout.getvalue(), stderr.getvalue()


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

    def test_import_grouped_bare_calls_are_records(self):
        code = (
            "use libc::{major, minor};\n"
            "pub fn pair(dev: u64) -> (u64, u64) {\n"
            "    (u64::from(major(dev)), u64::from(minor(dev)))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:3 "
                "(pair, bare-major)",
                err,
            )
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:3 "
                "(pair, bare-minor)",
                err,
            )
            self.assertNotIn("unresolved libc import", err)

    def test_import_single_bare_call_is_record(self):
        code = (
            "pub use libc::makedev;\n"
            "use libc;\n"
            "pub fn word() -> u64 {\n"
            "    makedev(8, 1)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:4 "
                "(word, bare-makedev)",
                err,
            )
            self.assertNotIn("unresolved libc import", err)

    def test_import_item_alias_bare_call_is_record(self):
        code = (
            "use libc::makedev as mkdev;\n"
            "pub fn word() -> u64 {\n"
            "    mkdev(8, 1)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:3 "
                "(word, bare-makedev)",
                err,
            )

    def test_import_module_alias_qualified_call_is_record(self):
        code = (
            "use libc as c;\n"
            "pub fn word() -> u64 {\n"
            "    c::makedev(8, 1)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:3 "
                "(word, alias-makedev)",
                err,
            )

    def test_import_self_alias_qualified_call_is_record(self):
        code = (
            "use libc::{self as c};\n"
            "pub fn word() -> u64 {\n"
            "    c::minor(9)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:3 "
                "(word, alias-minor)",
                err,
            )

    def test_import_glob_bare_calls_are_records(self):
        code = (
            "use libc::*;\n"
            "pub fn word(dev: u64) -> u64 {\n"
            "    makedev(u64::from(major(dev)) as u32, minor(dev) as u32)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            for kind in ("bare-major", "bare-minor", "bare-makedev"):
                self.assertIn(
                    "missing row: crates/shared/scopekit-procfs/src/maps.rs:3 "
                    f"(word, {kind})",
                    err,
                )

    def test_import_nested_mixed_group_resolves_selectively(self):
        code = (
            "use std::{collections::{HashMap}, fmt};\n"
            "use outer::{inner::{major}};\n"
            "use libc::minor;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(minor(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:5 "
                "(f, bare-minor)",
                err,
            )
            self.assertNotIn("unresolved libc import", err)

    def test_import_non_libc_nesting_binds_nothing(self):
        code = (
            "use outer::{inner::{major}};\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    major(dev)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 0, out + err)

    def test_import_multiline_use_tree_records(self):
        code = (
            "use libc::{\n"
            "    major,\n"
            "    minor,\n"
            "};\n"
            "pub fn pair(dev: u64) -> (u64, u64) {\n"
            "    (u64::from(major(dev)), u64::from(minor(dev)))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("(pair, bare-major)", err)
            self.assertIn("(pair, bare-minor)", err)

    def test_import_anchored_libc_root_records(self):
        code = (
            "use ::libc::makedev;\n"
            "pub fn word() -> u64 {\n"
            "    makedev(8, 1)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("(word, bare-makedev)", err)

    def test_import_extern_crate_alias_records(self):
        code = (
            "extern crate libc as c;\n"
            "pub fn word() -> u64 {\n"
            "    c::makedev(8, 1)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("(word, alias-makedev)", err)

    def test_import_self_relative_binds_conservatively(self):
        code = (
            "use self::major;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(major(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("(f, bare-major)", err)

    def test_import_malformed_non_libc_use_ignored(self):
        # Word boundary, not substring: a malformed tree whose name
        # merely contains `libc` is skipped, never refused.
        code = (
            "use mylibc::{x,,};\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 0, out + err)

    def test_import_malformed_libc_use_refuses(self):
        code = (
            "use libc::{major,,};\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "unresolved libc import: crates/shared/scopekit-procfs/src/maps.rs:1:",
                err,
            )

    def test_import_rebinding_libc_name_refuses(self):
        code = (
            "use other::thing as libc;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    libc::major(dev)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("local `libc` rebound", err)
            # The shadowed spelling must not record as the canonical
            # conversion; it routes to suspect for review instead.
            self.assertIn("(f, suspect-major)", err)
            self.assertNotIn("(f, libc-major)", err)

    def test_qualified_suspect_call_is_record(self):
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(foo::major(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:2 "
                "(f, suspect-major)",
                err,
            )

    def test_method_and_scoped_lookalikes_ignored(self):
        code = (
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use libc::major;\n"
            "}\n"
            "pub struct S;\n"
            "impl S {\n"
            "    pub fn major(&self) -> u64 {\n"
            "        0\n"
            "    }\n"
            "}\n"
            "pub fn f(word: u64) -> u64 {\n"
            "    let s = S;\n"
            "    let _ = s.major();\n"
            "    let _ = xmajora(word);\n"
            "    let _ = xmajor(word);\n"
            "    word\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 0, out + err)

    def test_use_tree_parser_truth_table(self):
        parse = self.cc._expand_use_tree
        tokenize = self.cc._tokenize_use_tree

        def expand(text):
            return parse(tokenize(text))

        items, modules, globs = expand("libc::major")
        self.assertEqual(items, [(("libc", "major"), "major")])
        self.assertEqual((modules, globs), ([], []))

        items, modules, globs = expand("libc::{major, minor as mn, makedev}")
        self.assertEqual(
            sorted(items),
            [
                (("libc", "major"), "major"),
                (("libc", "makedev"), "makedev"),
                (("libc", "minor"), "mn"),
            ],
        )

        items, modules, globs = expand("libc::unix::{major}")
        self.assertEqual(items, [(("libc", "unix", "major"), "major")])

        items, modules, globs = expand("libc::*")
        self.assertEqual(globs, [("libc",)])

        items, modules, globs = expand("libc::{self as c}")
        self.assertEqual(modules, [(("libc",), "c")])

        items, modules, globs = expand("libc::major as _")
        self.assertEqual((items, modules, globs), ([], [], []))

        items, modules, globs = expand("outer::{inner::{major}}")
        self.assertEqual(items, [(("outer", "inner", "major"), "major")])

        for bad in ("libc::", "libc::{major,,}", "libc::{major", "libc::major as", "libc::*::x"):
            with self.assertRaises(self.cc._UseParseError, msg=bad):
                expand(bad)

    def test_use_tree_tokenizer_shapes(self):
        tokenize = self.cc._tokenize_use_tree
        kinds = lambda text: [kind for kind, _ in tokenize(text)]
        self.assertEqual(
            kinds("libc::{major, minor as mn}"),
            ["ident", "colon2", "lbrace", "ident", "comma", "ident",
             "as", "ident", "rbrace"],
        )
        self.assertEqual(kinds("libc::*"), ["ident", "colon2", "star"])
        self.assertEqual(
            [text for _, text in tokenize("r#major")], ["major"]
        )
        self.assertEqual(kinds("libc:major")[1], "other")
        self.assertEqual(kinds("a<b")[1], "other")

    def test_import_binder_plus_real_import_resolves(self):
        code = (
            "fn f() -> impl Sized + use<'static> {\n"
            "    7\n"
            "}\n"
            "use libc::major;\n"
            "pub fn g(dev: u64) -> u64 {\n"
            "    u64::from(major(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("(g, bare-major)", err)
            self.assertNotIn("unresolved libc import", err)

    def test_import_submodule_glob_binds_conservatively(self):
        code = (
            "use libc::unix::*;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(major(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("(f, bare-major)", err)

    def test_import_self_module_shadow_refuses(self):
        code = (
            "use foo::{self as libc};\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("local `libc` rebound", err)

    def test_import_extern_rebinding_libc_refuses(self):
        code = (
            "extern crate foo as libc;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("local `libc` rebound", err)

    def test_import_root_group_records(self):
        code = (
            "use {libc::major};\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(major(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("(f, bare-major)", err)
            self.assertNotIn("unresolved libc import", err)

    def test_import_bare_module_is_noop(self):
        code = (
            "use libc;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(libc::major(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("(f, libc-major)", err)
            self.assertNotIn("unresolved libc import", err)
            self.assertNotIn("rebound", err)

    def test_resolve_bindings_truth_table(self):
        resolve = self.cc.resolve_libc_imports

        def bound(text):
            bindings, _, _, _, _ = resolve(text)
            return bindings

        self.assertEqual(bound("use libc::major;"), {"major": "major"})
        self.assertEqual(
            bound("use libc::{major, minor as mn};"),
            {"major": "major", "mn": "minor"},
        )
        self.assertEqual(
            bound("use libc::makedev as mkdev;"), {"mkdev": "makedev"}
        )
        self.assertEqual(
            bound("use libc::*;"),
            {"major": "major", "minor": "minor", "makedev": "makedev"},
        )
        self.assertEqual(bound("use foo::major;"), {})
        self.assertEqual(bound("use libc::c_int;"), {})
        self.assertEqual(bound("use self::major;"), {"major": "major"})
        self.assertEqual(bound("use crate::minor;"), {"minor": "minor"})
        self.assertEqual(bound("use super::makedev;"), {"makedev": "makedev"})
        _, aliases, _, _, _ = resolve("use libc as c;")
        self.assertEqual(aliases, {"c"})
        _, aliases, _, _, _ = resolve("use libc::{self as c};")
        self.assertEqual(aliases, {"c"})
        _, aliases, _, _, _ = resolve("use libc;")
        self.assertEqual(aliases, set())
        _, _, _, refusals, _ = resolve("use libc::{major,,};")
        self.assertEqual(len(refusals), 1)

    def test_rooted_call_is_suspect(self):
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(::major(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("(f, suspect-major)", err)

    def test_import_lines_themselves_never_record(self):
        code = (
            "use libc::makedev;\n"
            "use libc::{major, minor};\n"
            "extern crate from_kdev;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 0, out + err)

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

    def test_enclosing_fn_computed_only_for_record_lines(self):
        cc = self.cc
        # Structural perf pin: `enclosing_fn` scans back to the
        # enclosing `fn`, so calling it per line is quadratic on
        # large files. A large no-hit file must cost zero calls,
        # and a file with hits only one call per record line.
        lines = ["pub fn filler() -> u64 {", "    let mut x = 0u64;"]
        lines += [f"    x += {n};" for n in range(2000)]
        lines += ["    x", "}"]
        calls = []
        real = cc.enclosing_fn

        def counting(blanked_lines, depths, line):
            calls.append(line)
            return real(blanked_lines, depths, line)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fixture_root(base)
            target = base / "src/big.rs"
            target.write_text("\n".join(lines) + "\n")
            old = cc.enclosing_fn
            cc.enclosing_fn = counting
            try:
                records, _ = cc.scan_file(str(base), "src/big.rs")
            finally:
                cc.enclosing_fn = old
        self.assertEqual(records, [])
        self.assertEqual(calls, [])
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fixture_root(base)
            hit = (
                "pub fn with_hit(dev: u64) -> (u64, u64) {\n"
                "    crate::maps::Device::from_kdev(dev)\n"
                "}\n"
                + "\n".join(f"pub fn pad{n}() {{}}" for n in range(500))
                + "\n"
            )
            (base / "src/hit.rs").write_text(hit)
            old = cc.enclosing_fn
            cc.enclosing_fn = counting
            try:
                records, _ = cc.scan_file(str(base), "src/hit.rs")
            finally:
                cc.enclosing_fn = old
        self.assertEqual(len(records), 1)
        self.assertEqual(calls, [2])


if __name__ == "__main__":
    unittest.main()
