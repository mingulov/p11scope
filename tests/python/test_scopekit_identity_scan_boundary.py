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
nested, renamed), and unknown shapes are records or refusals,
never silent except for the documented residuals: bare and
module-alias calls are records, anything else qualified is suspect
for review, an unbound bare call is suspect unless the file defines
that name, a bound local in value position records, every import
binding a conversion name records on its own line, canonical paths
match as token sequences, any `*` inside any use tree refuses
unless the file is on the explicit glob allowlist, a raw spelling
of a tracked conversion name refuses, and any unresolvable `libc`
import form (or unparseable import mentioning a conversion name)
is a typed refusal.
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


def run_checker_emit(cc, root):
    """(rc, stdout, stderr) for `--emit-records` on a fixture root."""
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        rc = cc.main(["--root", str(root), "--emit-records"])
    return rc, stdout.getvalue(), stderr.getvalue()


def assert_glob_refusal(testcase, cc, code, line):
    """rc=1 with an `unresolved glob import` refusal at `line`."""
    with tempfile.TemporaryDirectory(prefix="identity-glob-") as work:
        root = fixture_root(
            Path(work),
            ("scopekit-procfs", "src/maps.rs", code),
        )
        rc, out, err = run_checker(cc, root)
        testcase.assertEqual(rc, 1, out + err)
        testcase.assertIn("unresolved glob import: ", err)
        testcase.assertIn(f"src/maps.rs:{line}:", err)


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
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:1 "
                "(<top>, import-major)",
                err,
            )
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:1 "
                "(<top>, import-minor)",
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
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:1 "
                "(<top>, import-makedev)",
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
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:1 "
                "(<top>, import-makedev)",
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
            self.assertNotIn("src/maps.rs:1", err)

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
            self.assertNotIn("src/maps.rs:1", err)

    def test_import_glob_refuses(self):
        # No glob binds by fiat, not even a literal `libc::*`: any
        # star in any use tree refuses unless the file is allowlisted
        # (glob spellings are not parsed at all).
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
            self.assertIn("unresolved glob import: ", err)
            self.assertIn("src/maps.rs:1:", err)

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
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:2 "
                "(<top>, suspect-major)",
                err,
            )
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:3 "
                "(<top>, import-minor)",
                err,
            )
            self.assertNotIn("unresolved libc import", err)

    def test_import_non_libc_nesting_is_suspect(self):
        # Fail-closed: an import the file cannot resolve is not proof
        # of non-membership. The unknown-target import records on its
        # own line, and the unbound bare call records too.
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
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:1 "
                "(<top>, suspect-major)",
                err,
            )
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:3 "
                "(f, suspect-major)",
                err,
            )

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
            self.assertIn("src/maps.rs:1 (<top>, import-major)", err)
            self.assertIn("src/maps.rs:1 (<top>, import-minor)", err)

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
            self.assertIn("src/maps.rs:1 (<top>, import-makedev)", err)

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
            self.assertNotIn("src/maps.rs:1", err)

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
            self.assertIn("src/maps.rs:1 (<top>, suspect-major)", err)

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
        # Method calls, mid-identifier matches and the method
        # definition stay silent despite the binding. The `use` line
        # itself is a test-span backstop record (the import may feed
        # conversions); it is the ONLY problem in this fixture.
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
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "uncovered test record: "
                "crates/shared/scopekit-procfs/src/maps.rs:3 (import-major)",
                err,
            )
            self.assertNotIn("missing row", err)
            self.assertNotIn("bare-major", err)
            self.assertNotIn("suspect-major", err)
            self.assertNotIn("value-major", err)

    def test_use_tree_parser_truth_table(self):
        parse = self.cc._expand_use_tree
        tokenize = self.cc._tokenize_use_tree

        def expand(text):
            return parse(tokenize(text))

        # Stars never reach the parser: the resolver intercepts any
        # use tree containing a star token first (refuse unless the
        # file is allowlisted), so the grammar has no glob branch and
        # a star is a parse error.
        items, modules = expand("libc::major")
        self.assertEqual(items, [(("libc", "major"), "major")])
        self.assertEqual(modules, [])

        items, _ = expand("libc::{major, minor as mn, makedev}")
        self.assertEqual(
            sorted(items),
            [
                (("libc", "major"), "major"),
                (("libc", "makedev"), "makedev"),
                (("libc", "minor"), "mn"),
            ],
        )

        items, _ = expand("libc::unix::{major}")
        self.assertEqual(items, [(("libc", "unix", "major"), "major")])

        _, modules = expand("libc::{self as c}")
        self.assertEqual(modules, [(("libc",), "c")])

        items, modules = expand("libc::major as _")
        self.assertEqual((items, modules), ([], []))

        items, _ = expand("outer::{inner::{major}}")
        self.assertEqual(items, [(("outer", "inner", "major"), "major")])

        for bad in (
            "libc::",
            "libc::{major,,}",
            "libc::{major",
            "libc::major as",
            "libc::*::x",
            "libc::*",
            "outer::{*}",
            "outer::{*, other}",
        ):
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
            self.assertIn("src/maps.rs:4 (<top>, import-major)", err)
            self.assertNotIn("unresolved libc import", err)

    def test_import_submodule_glob_refuses(self):
        # A libc-rooted glob refuses like any other: no spelling
        # binds by fiat, so submodule depth changes nothing.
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
            self.assertIn("unresolved glob import: ", err)
            self.assertIn("src/maps.rs:1:", err)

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
            self.assertIn("src/maps.rs:1 (<top>, import-major)", err)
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
            self.assertNotIn("src/maps.rs:1", err)
            self.assertNotIn("unresolved libc import", err)
            self.assertNotIn("rebound", err)

    def test_resolve_bindings_truth_table(self):
        resolve = self.cc.resolve_libc_imports

        def bound(text, **kwargs):
            bindings, _, _, _, _, _ = resolve(text, **kwargs)
            return bindings

        def imported(text, **kwargs):
            *_, records = resolve(text, **kwargs)
            return records

        def refused(text, **kwargs):
            _, _, _, refusals, _, _ = resolve(text, **kwargs)
            return refusals

        self.assertEqual(bound("use libc::major;"), {"major": "major"})
        self.assertEqual(
            bound("use libc::{major, minor as mn};"),
            {"major": "major", "mn": "minor"},
        )
        self.assertEqual(
            bound("use libc::makedev as mkdev;"), {"mkdev": "makedev"}
        )
        self.assertEqual(bound("use libc::*;"), {})
        self.assertEqual(bound("use foo::major;"), {})
        self.assertEqual(bound("use libc::c_int;"), {})
        self.assertEqual(bound("use self::major;"), {"major": "major"})
        self.assertEqual(bound("use crate::minor;"), {"minor": "minor"})
        self.assertEqual(bound("use super::makedev;"), {"makedev": "makedev"})
        _, aliases, _, _, _, _ = resolve("use libc as c;")
        self.assertEqual(aliases, {"c"})
        _, aliases, _, _, _, _ = resolve("use libc::{self as c};")
        self.assertEqual(aliases, {"c"})
        _, aliases, _, _, _, _ = resolve("use libc;")
        self.assertEqual(aliases, set())
        _, _, _, refusals, _, _ = resolve("use libc::{major,,};")
        self.assertEqual(len(refusals), 1)
        # Any star in any use tree refuses (order-independent:
        # spelling is never parsed, so declaration order cannot
        # matter); an allowlisted file skips only its exact pinned
        # texts, and any other star refuses as stale.
        for tree, star_item in (
            ("use libc as hidden;\nuse hidden::*;\n", "use hidden::*"),
            ("use hidden::*;\nuse libc as hidden;\n", "use hidden::*"),
            ("use libc as hidden;\nuse hidden::{*};\n", "use hidden::{*}"),
            ("use hidden::{self, *};\n", "use hidden::{self, *}"),
            ("use outer::*;\n", "use outer::*"),
            ("use outer::{*};\n", "use outer::{*}"),
            ("use outer::{*, other};\n", "use outer::{*, other}"),
            ("use outer::{inner::{*}};\n", "use outer::{inner::{*}}"),
            ("use outer::{inner::*};\n", "use outer::{inner::*}"),
            ("use libc::*;\n", "use libc::*"),
            ("use libc::{*};\n", "use libc::{*}"),
            ("use libc::unix::*;\n", "use libc::unix::*"),
        ):
            with self.subTest(tree=tree.split("\n")[0]):
                refusals = refused(tree)
                self.assertEqual(len(refusals), 1)
                self.assertEqual(refusals[0][1], "unresolved glob import")
                self.assertEqual(bound(tree), {})
                stale = refused(tree, allowed_star_items=())
                self.assertEqual(len(stale), 1)
                self.assertEqual(stale[0][1], "stale glob allowlist")
                self.assertEqual(
                    refused(tree, allowed_star_items=(star_item,)), []
                )
        # Import backstop records: libc-rooted conversion imports
        # record import-<name>; module-relative or unknown targets
        # record suspect-<name>; anything else records nothing.
        self.assertEqual(imported("use libc::major;"), [(1, "import-major")])
        self.assertEqual(
            imported("use libc::{major, minor as mn};"),
            [(1, "import-major"), (1, "import-minor")],
        )
        self.assertEqual(
            imported("use libc::makedev as mkdev;"), [(1, "import-makedev")]
        )
        self.assertEqual(imported("use libc::*;"), [])
        self.assertEqual(imported("use foo::major;"), [(1, "suspect-major")])
        self.assertEqual(
            imported("use outer::{inner::{major}};"), [(1, "suspect-major")]
        )
        self.assertEqual(imported("use foo::bar as major;"), [(1, "suspect-major")])
        self.assertEqual(imported("use self::major;"), [(1, "suspect-major")])
        self.assertEqual(imported("use crate::minor;"), [(1, "suspect-minor")])
        self.assertEqual(imported("use libc::c_int;"), [])
        self.assertEqual(imported("use libc;"), [])
        self.assertEqual(imported("use libc as c;"), [])
        self.assertEqual(imported("use libc::{self as c};"), [])
        self.assertEqual(imported("use foo::*;"), [])
        self.assertEqual(
            imported("use libc::major;\nuse other::thing as libc;\n"),
            [(1, "suspect-major")],
        )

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

    def test_conversion_import_lines_record_backstop(self):
        # Fail-closed backstop: a conversion imported here may be
        # re-exported or passed as a value where no call shape names
        # it, so the import itself records. Anything else on an
        # import line stays silent.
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
            self.assertEqual(rc, 1, out + err)
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:1 "
                "(<top>, import-makedev)",
                err,
            )
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:2 "
                "(<top>, import-major)",
                err,
            )
            self.assertIn(
                "missing row: crates/shared/scopekit-procfs/src/maps.rs:2 "
                "(<top>, import-minor)",
                err,
            )
            self.assertNotIn("src/maps.rs:3", err)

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

    def test_canonical_path_with_whitespace_records(self):
        # Token-equivalent spellings: whitespace around `::` is
        # insignificant in Rust paths, so it records like the
        # canonical spelling instead of going silent.
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(libc:: major(dev))\n"
            "}\n"
            "pub fn g(dev: u64) -> u64 {\n"
            "    u64::from(libc ::minor(dev))\n"
            "}\n"
            "pub fn h(a: u32, b: u32) -> u64 {\n"
            "    libc /* bridge */ :: makedev(a, b)\n"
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
            self.assertIn("(g, libc-minor)", err)
            self.assertIn("(h, libc-makedev)", err)
            self.assertNotIn("suspect-", err)

    def test_canonical_path_across_line_break_records(self):
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(libc::\n"
            "        major(dev))\n"
            "}\n"
            "pub fn g(dev: u64) -> u64 {\n"
            "    u64::from(foo::\n"
            "        minor(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:3 (f, libc-major)", err)
            self.assertIn("src/maps.rs:7 (g, suspect-minor)", err)

    def test_reexport_import_without_call_records(self):
        # The backstop: a re-exported conversion records on its
        # import line even when no call shape names it here.
        code = "pub use libc::major as decode_major;\n"
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/ops.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/ops.rs:1 (<top>, import-major)", err)

    def test_unknown_target_import_records_suspect(self):
        code = (
            "use outer::major;\n"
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
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:1 (<top>, suspect-major)", err)
            self.assertIn("src/maps.rs:3 (f, suspect-major)", err)

    def test_renamed_to_conversion_import_records_suspect(self):
        code = "use foo::bar as major;\n"
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:1 (<top>, suspect-major)", err)

    def test_bound_value_use_records(self):
        # Taking the conversion as a value (`let f = major;`) is not
        # a call, but the conversion escapes: it records.
        code = (
            "use libc::major;\n"
            "pub fn pair(dev: u64) -> u64 {\n"
            "    let decode = major;\n"
            "    u64::from(decode(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:1 (<top>, import-major)", err)
            self.assertIn("src/maps.rs:3 (pair, value-major)", err)

    def test_qualified_value_uses_route(self):
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    let direct = libc::major;\n"
            "    let other = ops::minor;\n"
            "    u64::from(direct(dev)) + u64::from(other(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:2 (f, libc-major)", err)
            self.assertIn("src/maps.rs:3 (f, suspect-minor)", err)

    def test_parenthesized_callee_records(self):
        bound = (
            "use libc::major;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from((major)(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", bound),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:3 (f, bare-major)", err)
            self.assertNotIn("value-major", err)
        nested = (
            "pub fn g(dev: u64) -> u64 {\n"
            "    u64::from(((minor))(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", nested),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:2 (g, suspect-minor)", err)
        spaced = (
            "pub fn h(dev: u64) -> u64 {\n"
            "    u64::from(( major ) ( dev ))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", spaced),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:2 (h, suspect-major)", err)

    def test_unbound_bare_call_is_suspect_unless_defined(self):
        code = (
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
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:2 (f, suspect-major)", err)
        local = (
            "pub fn major(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    major(dev)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", local),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 0, out + err)

    def test_cross_file_reexport_pair_fails(self):
        # The review's re-export probe: `decode_major` names
        # `libc::major` across files with no visible call shape at
        # the import. The backstop record fails the empty inventory.
        ops = "pub use libc::major as decode_major;\n"
        maps = (
            "use crate::ops::decode_major;\n"
            "pub fn pair(dev: u64) -> u64 {\n"
            "    u64::from(decode_major(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/ops.rs", ops),
                extra_files={"crates/shared/scopekit-procfs/src/maps.rs": maps},
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/ops.rs:1 (<top>, import-major)", err)

    def test_function_pointer_alias_fails(self):
        # The review's function-value probe: the conversion escapes
        # as a value and is called under another name.
        code = (
            "use libc::major;\n"
            "pub fn pair(dev: u64) -> u64 {\n"
            "    let decode = major;\n"
            "    u64::from(decode(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:3 (pair, value-major)", err)

    def test_malformed_conversion_import_refuses(self):
        code = (
            "use foo::{major,,};\n"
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
            self.assertIn("unresolved conversion import: ", err)
            self.assertIn("src/maps.rs:1:", err)

    def test_unbound_value_shapes_stay_silent(self):
        # A bare conversion name in pure value position, with no
        # import binding it, cannot name libc's conversion (it would
        # not compile; macros are the documented residual). The
        # libc-fed cases are caught at their import instead.
        code = (
            "pub struct Device {\n"
            "    pub major: u64,\n"
            "    pub minor: u64,\n"
            "}\n"
            "pub fn pair(major: u64, minor: u64) -> Device {\n"
            "    Device { major, minor }\n"
            "}\n"
            "pub fn word(device: Device) -> (u64, u64) {\n"
            "    (device.major, device.minor)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 0, out + err)

    def test_generic_definition_with_binding_stays_silent(self):
        # A generic definition has no `name(` call shape, so only the
        # definition check keeps the value scan off it.
        code = (
            "use libc::major;\n"
            "pub struct S;\n"
            "impl S {\n"
            "    pub fn major<T>(&self, _x: T) -> u64 {\n"
            "        0\n"
            "    }\n"
            "}\n"
            "pub fn f() -> u64 {\n"
            "    0\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:1 (<top>, import-major)", err)
            self.assertNotIn("value-major", err)
            self.assertNotIn("bare-major", err)

    def test_spaced_method_call_stays_silent(self):
        code = (
            "pub fn f(word: u64) -> u64 {\n"
            "    let _ = word . major ();\n"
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

    def test_call_across_line_break_records(self):
        # A call paren broken onto the next line is still a call.
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    major\n"
            "        (dev)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:2 (f, suspect-major)", err)

    def test_rooted_value_use_is_suspect(self):
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    let decode = ::major;\n"
            "    u64::from(decode(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:2 (f, suspect-major)", err)

    def test_cross_line_method_call_stays_silent(self):
        code = (
            "pub fn f(word: u64) -> u64 {\n"
            "    let _ = word.\n"
            "        major();\n"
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

    def test_qualifier_before_line_break_routes(self):
        # `qualifier` newline `::name(` parses as qualified.
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(foo\n"
            "        ::minor(dev))\n"
            "}\n"
            "pub fn g(dev: u64) -> u64 {\n"
            "    u64::from(libc\n"
            "        ::major(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:3 (f, suspect-minor)", err)
            self.assertIn("src/maps.rs:7 (g, libc-major)", err)

    def test_bound_cross_line_qualified_value_routes_once(self):
        # `foo::` newline `major;` with a binding: the qualified
        # occurrence routes suspect exactly once (the value scan
        # defers to it; no value-* twin).
        code = (
            "use libc::major;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    let other = foo::\n"
            "        major;\n"
            "    u64::from(other(dev))\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:4 (f, suspect-major)", err)
            self.assertNotIn("value-major", err)

    def test_midline_name_after_path_break_not_qualified(self):
        # Only a line-head name continues a `qualifier::` break; a
        # mid-line name is an argument like any other (silent when
        # unbound, value-* when bound — never qualified).
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    let pair = foo::\n"
            "        bar(major);\n"
            "    pair\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 0, out + err)

    def test_renamed_local_shapes(self):
        code = (
            "use libc::makedev as mkdev;\n"
            "pub fn f() -> u64 {\n"
            "    let direct = (mkdev)(8, 1);\n"
            "    let broken = mkdev\n"
            "        (8, 1);\n"
            "    direct + broken\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:3 (f, bare-makedev)", err)
            self.assertIn("src/maps.rs:4 (f, bare-makedev)", err)
            self.assertNotIn("value-makedev", err)

    def test_qualified_renamed_local_stays_silent(self):
        # `foo::mkdev` names foo's item, never the import — same line
        # or across a line break.
        code = (
            "use libc::makedev as mkdev;\n"
            "pub fn f() -> u64 {\n"
            "    foo::mkdev(8, 1)\n"
            "}\n"
            "pub fn g() -> u64 {\n"
            "    foo::\n"
            "        mkdev(8, 1)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:1 (<top>, import-makedev)", err)
            self.assertNotIn("src/maps.rs:3", err)
            self.assertNotIn("src/maps.rs:7", err)

    def test_alias_base_glob_refuses(self):
        # A glob through a tracked libc alias provably draws from
        # libc (via the checker's own table) but its bindings are
        # unenumerable: binding nothing would be a proven hole, so
        # the import refuses instead of staying silent.
        code = (
            "use libc as hidden;\n"
            "use hidden::*;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-identity2", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved glob import: ", err)
            self.assertIn("src/maps.rs:2:", err)
        deep = (
            "use libc as hidden;\n"
            "use hidden::unix::*;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-identity2", "src/maps.rs", deep),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved glob import: ", err)

    def test_raw_ident_refuses(self):
        # Raw spellings of tracked conversion names are token-equal
        # to the bare names but invisible to every matcher; the
        # checker refuses them instead of modeling Rust lexing.
        for name in ("major", "minor", "makedev"):
            with self.subTest(shape=f"value-{name}"):
                code = (
                    "pub fn f(dev: u64) -> u64 {\n"
                    f"    let decode = libc::r#{name};\n"
                    "    u64::from(decode(dev))\n"
                    "}\n"
                )
                with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
                    root = fixture_root(
                        Path(work),
                        ("scopekit-procfs", "src/maps.rs", code),
                    )
                    rc, out, err = run_checker(self.cc, root)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn("unresolved raw identifier: ", err)
                    self.assertIn("src/maps.rs:2:", err)
            with self.subTest(shape=f"call-{name}"):
                code = (
                    "pub fn f(dev: u64) -> u64 {\n"
                    f"    u64::from(libc::r#{name}(dev))\n"
                    "}\n"
                )
                with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
                    root = fixture_root(
                        Path(work),
                        ("scopekit-procfs", "src/maps.rs", code),
                    )
                    rc, out, err = run_checker(self.cc, root)
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn("unresolved raw identifier: ", err)

    def test_glob_refuses_at_import_line(self):
        # The glob refuses at its own import line, before any use of
        # the name is even considered: cfg-gated and out-of-scope
        # definitions cannot smuggle a binding past the check.
        cfg = (
            "use outer::*;\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let _word = u64::from(major(8));\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", cfg),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved glob import: ", err)
            self.assertIn("src/maps.rs:1:", err)
        scoped = (
            "use outer::*;\n"
            "mod inner {\n"
            "    pub fn major(dev: u64) -> u32 {\n"
            "        dev as u32\n"
            "    }\n"
            "}\n"
            "fn main() {\n"
            "    let _word = u64::from(major(8));\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", scoped),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved glob import: ", err)
            self.assertIn("src/maps.rs:1:", err)

    def test_devin_alias_glob_cfg_probe_refuses(self):
        # The review's exact probe: in a non-test build `major` is
        # the libc conversion through the aliased glob, while the
        # only local definition is cfg-gated out. Zero records and
        # zero refusals would be a false green; the glob refuses.
        code = (
            "use libc as hidden;\n"
            "use hidden::*;\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let _word = u64::from(major(8));\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-identity2", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved glob import: ", err)
            self.assertIn("src/maps.rs:2:", err)

    def test_devin_raw_ident_value_probe_refuses(self):
        # The review's exact probe: the conversion escapes as a
        # value under its raw spelling with no import to backstop.
        code = (
            "fn main() {\n"
            "    let decode = libc::r#major;\n"
            "    let _word = u64::from(decode(8));\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved raw identifier: ", err)
            self.assertIn("src/maps.rs:2:", err)

    def test_unterminated_use_conversion_refuses(self):
        code = "use foo::major"
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved conversion import: ", err)
            self.assertIn("src/maps.rs:1:", err)

    def test_extern_crate_unparseable_conversion_refuses(self):
        code = (
            "extern crate foo::major;\n"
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
            self.assertIn("unresolved conversion import: ", err)
            self.assertIn("src/maps.rs:1:", err)

    def test_extern_crate_unterminated_conversion_refuses(self):
        code = "extern crate major"
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved conversion import: ", err)
            self.assertIn("src/maps.rs:1:", err)

    def test_emit_records_honours_refusals(self):
        clean = (
            "pub fn f(dev: u64) -> (u64, u64) {\n"
            "    crate::maps::Device::from_kdev(dev)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", clean),
            )
            rc, out, err = run_checker_emit(self.cc, root)
            self.assertEqual(rc, 0, out + err)
            self.assertIn("from_kdev", out)
            self.assertEqual(err, "")
        refused = (
            "use foo::{major,,};\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", refused),
            )
            rc, out, err = run_checker_emit(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved conversion import", err)
        # Evidence stays complete: a record beside a refusal still
        # prints its TSV row on stdout while the exit refuses.
        mixed = (
            "use foo::{major,,};\n"
            "pub fn f(dev: u64) -> (u64, u64) {\n"
            "    crate::maps::Device::from_kdev(dev)\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", mixed),
            )
            rc, out, err = run_checker_emit(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("unresolved conversion import", err)
            rows = [line for line in out.split("\n") if "from_kdev" in line]
            self.assertEqual(len(rows), 1, out)
            self.assertIn("crates/shared/scopekit-procfs/src/maps.rs", rows[0])

    def test_shadowed_binding_records_overapproximates(self):
        # Shadowing is not modeled: a local rebinding a bound name
        # still records. Spurious row, never a miss.
        code = (
            "use libc::major;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    let major = dev;\n"
            "    major\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-import-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("src/maps.rs:3 (f, value-major)", err)
            self.assertIn("src/maps.rs:4 (f, value-major)", err)

    def test_glob_cfg_fn_value_refuses(self):
        # ember F1 / Devin 1 value probe: in a non-test build the
        # glob is the only `major` and the value escapes with zero
        # records; the glob refuses at its import line instead.
        code = (
            "use outer::*;\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let decode = major;\n"
            "    let _word = u64::from(decode(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 1)

    def test_glob_no_fn_value_refuses(self):
        # ember F1 no-fn shape: no definition at all, value only.
        code = (
            "use outer::*;\n"
            "fn main() {\n"
            "    let decode = major;\n"
            "    let _word = u64::from(decode(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 1)

    def test_glob_inner_mod_fn_value_refuses(self):
        # ember F1 inner-module shape: the only definition is out
        # of scope, the value is the only use.
        code = (
            "use outer::*;\n"
            "mod inner {\n"
            "    pub fn major(dev: u64) -> u32 {\n"
            "        dev as u32\n"
            "    }\n"
            "}\n"
            "fn main() {\n"
            "    let decode = major;\n"
            "    let _word = u64::from(decode(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 1)

    def test_glob_alias_chain_value_refuses(self):
        # ember F1 / Devin 1 transitive-alias probe: the provenance
        # chain is visible but unmodeled, the value escapes silent.
        code = (
            "use libc as c;\n"
            "use c::{self as d};\n"
            "use d::*;\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let decode = major;\n"
            "    let _word = u64::from(decode(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 3)

    def test_glob_fn_body_value_refuses(self):
        # ember F1 fn-body shape: the glob lives in the function
        # body, so file position distinguishes nothing.
        code = (
            "fn main() {\n"
            "    use outer::*;\n"
            "    let decode = major;\n"
            "    let _word = u64::from(decode(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 2)

    def test_glob_self_value_refuses(self):
        # ember F1 `self::` shape: a module-relative glob feeds
        # the value like any other.
        code = (
            "use self::inner::*;\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let decode = major;\n"
            "    let _word = u64::from(decode(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 1)

    def test_glob_test_module_value_refuses(self):
        # ember F1 test-module shape: refusals fire in test
        # regions too (test records are inventoried, not exempt).
        code = (
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn decodes() {\n"
            "        let decode = major;\n"
            "        let _word = u64::from(decode(8));\n"
            "    }\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 3)

    def test_grouped_glob_call_refuses(self):
        # ember F2 / Devin 2 grouped probe: `::{*}` never reaches
        # glob routing in a spelling parser; the star refuses.
        code = (
            "use outer::{*};\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let _word = u64::from(major(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 1)

    def test_grouped_glob_mixed_refuses(self):
        # ember F2 / Devin 2 mixed-group spelling.
        code = (
            "use outer::{*, other};\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let _word = u64::from(major(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 1)

    def test_grouped_glob_nested_refuses(self):
        # ember F2 nested-group spelling.
        code = (
            "use outer::{inner::{*}};\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let _word = u64::from(major(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 1)

    def test_grouped_alias_glob_call_refuses(self):
        # ember F2 / Devin 2 / savant §2: grouped glob through a
        # tracked libc alias, call position.
        code = (
            "use libc as hidden;\n"
            "use hidden::{*};\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let _word = u64::from(major(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 2)

    def test_grouped_alias_glob_value_refuses(self):
        # ember F2 alias grouped glob, value position.
        code = (
            "use libc as hidden;\n"
            "use hidden::{*};\n"
            "fn main() {\n"
            "    let decode = major;\n"
            "    let _word = u64::from(decode(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 2)

    def test_grouped_alias_glob_self_mixed_refuses(self):
        # savant §2 `hidden::{self, *}` spelling (live in-tree as
        # `JournalGap::{self, *}`).
        code = (
            "use libc as hidden;\n"
            "use hidden::{self, *};\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let _word = u64::from(major(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 2)

    def test_grouped_libc_glob_refuses(self):
        # ember F2 truth-table pin: the literal grouped libc glob
        # refuses by rule, not by parse-error accident.
        code = (
            "use libc::{*};\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    u64::from(major(dev))\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 1)

    def test_grouped_inner_path_glob_refuses(self):
        # ember F2 control: the inner-path spelling refused before
        # via routing; it still refuses, now by the star rule.
        code = (
            "use outer::{inner::*};\n"
            "#[cfg(test)]\n"
            "fn major(dev: u64) -> u32 {\n"
            "    dev as u32\n"
            "}\n"
            "fn main() {\n"
            "    let _word = u64::from(major(8));\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 1)

    def test_unicode_ident_glob_refuses(self):
        # Devin 2 finding 1: a valid Rust identifier holding U+0301
        # (combining mark) must not suppress the star refusal. The
        # rule is lexical (`*` in the item), so no identifier
        # tokenization is involved at all.
        cafe = "cafe\u0301"  # U+0301 combining acute, explicit escape
        self.assertEqual([hex(ord(c)) for c in cafe if ord(c) > 127], ["0x301"])
        code = (
            f"mod {cafe} {{\n"
            "    pub fn major(dev: u64) -> u32 {\n"
            "        dev as u32\n"
            "    }\n"
            "}\n"
            "mod consumer {\n"
            f"    use crate::{cafe}::*;\n"
            "    pub fn run() {\n"
            "        let decode = major;\n"
            "        let _word = u64::from(decode(8));\n"
            "    }\n"
            "}\n"
            "fn main() {\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 7)

    def test_dollar_crate_glob_refuses(self):
        # savant 2 finding 1: `$crate` is live import vocabulary
        # inside macro_rules; its `$` must not suppress the star
        # refusal either (same lexical rule, no tokenizer).
        code = (
            "macro_rules! m {\n"
            "    () => {\n"
            "        use $crate::things::*;\n"
            "    };\n"
            "}\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        assert_glob_refusal(self, self.cc, code, 3)

    def test_prose_use_with_star_stays_silent(self):
        # Healthy twin: prose starting with `use` inside a
        # misread raw string (the live
        # tests/object_producer_owner_store.rs shape) holds a star
        # but is not an import: non-import vocabulary never refuses.
        terminated = (
            "pub fn f() -> u64 {\n"
            "    let blob = r##\"seed \" use the x's * y; tail\"##;\n"
            "    7\n"
            "}\n"
        )
        unterminated = (
            "pub fn f() -> u64 {\n"
            "    let blob = r##\"seed \" use the same * key\"##;\n"
            "    7\n"
            "}\n"
        )
        for code in (terminated, unterminated):
            with tempfile.TemporaryDirectory(prefix="identity-glob-") as work:
                root = fixture_root(
                    Path(work),
                    ("scopekit-procfs", "src/maps.rs", code),
                )
                rc, out, err = run_checker(self.cc, root)
                self.assertEqual(rc, 0, out + err)

    def test_allowlisted_glob_skips(self):
        # An allowlisted file's PINNED glob is skipped: no refusal,
        # no bindings. The entry is test-local (added and removed
        # around the run).
        rel = "crates/shared/scopekit-procfs/src/maps.rs"
        code = (
            "use outer::*;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        self.cc.GLOB_ALLOWLIST[rel] = (
            "NOBARE: test-only entry",
            ("use outer::*",),
        )
        try:
            with tempfile.TemporaryDirectory(prefix="identity-glob-") as work:
                root = fixture_root(
                    Path(work),
                    ("scopekit-procfs", "src/maps.rs", code),
                )
                rc, out, err = run_checker(self.cc, root)
                self.assertEqual(rc, 0, out + err)
        finally:
            del self.cc.GLOB_ALLOWLIST[rel]

    def test_stale_nobare_allowlist_refuses(self):
        # A NOBARE entry whose file gains a bare conversion token
        # refuses as stale: the vetting premise broke.
        rel = "crates/shared/scopekit-procfs/src/maps.rs"
        code = (
            "use outer::*;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    let decode = major;\n"
            "    u64::from(decode(dev))\n"
            "}\n"
        )
        self.cc.GLOB_ALLOWLIST[rel] = (
            "NOBARE: test-only entry",
            ("use outer::*",),
        )
        try:
            with tempfile.TemporaryDirectory(prefix="identity-glob-") as work:
                root = fixture_root(
                    Path(work),
                    ("scopekit-procfs", "src/maps.rs", code),
                )
                rc, out, err = run_checker(self.cc, root)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("stale glob allowlist", err)
        finally:
            del self.cc.GLOB_ALLOWLIST[rel]

    def test_allowlisted_unpinned_glob_refuses(self):
        # Devin 2 finding 2: a NEW glob in an allowlisted file is
        # not covered by the vetted pins — `pub use libc::*;` holds
        # no bare conversion token, so only the pin check refuses.
        rel = "crates/shared/scopekit-procfs/src/maps.rs"
        code = (
            "use outer::*;\n"
            "pub use libc::*;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        self.cc.GLOB_ALLOWLIST[rel] = (
            "NOBARE: test-only entry",
            ("use outer::*",),
        )
        try:
            with tempfile.TemporaryDirectory(prefix="identity-glob-") as work:
                root = fixture_root(
                    Path(work),
                    ("scopekit-procfs", "src/maps.rs", code),
                )
                rc, out, err = run_checker(self.cc, root)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("stale glob allowlist", err)
                self.assertIn("src/maps.rs:2:", err)
        finally:
            del self.cc.GLOB_ALLOWLIST[rel]

    def test_allowlist_pin_is_exact_text(self):
        # Pins are exact vetted use-statement text: the same glob
        # with different spacing is a different text and refuses.
        rel = "crates/shared/scopekit-procfs/src/maps.rs"
        code = (
            "use  outer::*;\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        self.cc.GLOB_ALLOWLIST[rel] = (
            "NOBARE: test-only entry",
            ("use outer::*",),
        )
        try:
            with tempfile.TemporaryDirectory(prefix="identity-glob-") as work:
                root = fixture_root(
                    Path(work),
                    ("scopekit-procfs", "src/maps.rs", code),
                )
                rc, out, err = run_checker(self.cc, root)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("stale glob allowlist", err)
        finally:
            del self.cc.GLOB_ALLOWLIST[rel]

    def test_allowlisted_mixed_tree_refuses(self):
        # savant 2 finding 4: a star tree naming a conversion
        # (`use outer::{major, *}`) refuses even when allowlisted
        # and pinned — the explicit import's backstop record must
        # never be skipped away.
        rel = "crates/shared/scopekit-procfs/src/maps.rs"
        code = (
            "use outer::{major, *};\n"
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        self.cc.GLOB_ALLOWLIST[rel] = (
            "NOBARE: test-only entry",
            ("use outer::{major, *}",),
        )
        try:
            with tempfile.TemporaryDirectory(prefix="identity-glob-") as work:
                root = fixture_root(
                    Path(work),
                    ("scopekit-procfs", "src/maps.rs", code),
                )
                rc, out, err = run_checker(self.cc, root)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("unresolved conversion import", err)
        finally:
            del self.cc.GLOB_ALLOWLIST[rel]

    def test_bare_token_range_end_counts(self):
        # savant 2 finding 2: `..major` (range end/pattern) is a
        # bare conversion value, not a `.major` field read.
        bare = self.cc._bare_conversion_token
        self.assertIsNotNone(bare("let r = 0..major;\n"))
        self.assertIsNotNone(bare("let r = 0..=major;\n"))
        self.assertIsNone(bare("let x = value.major;\n"))

    def test_bare_token_spaced_qualified_excluded(self):
        # ember 2 finding 2: whitespace between `::` and the name
        # does not make a qualified occurrence bare.
        bare = self.cc._bare_conversion_token
        self.assertIsNone(bare("    u64::from(libc :: major(dev))\n"))
        self.assertIsNone(bare("    u64::from(libc  ::  major(dev))\n"))
        self.assertIsNotNone(bare("    let decode = major;\n"))

    def test_misplaced_site_row_is_red(self):
        # savant 2 finding 3: a site row naming a file/line without
        # the item reds ("no live record") — the committed RED
        # self-check for item-anchored rows.
        code = (
            "pub fn f(dev: u64) -> u64 {\n"
            "    dev\n"
            "}\n"
        )
        callers = (
            "# Inventory with a misplaced row.\n"
            "## Site inventory\n"
            "\n"
            "| site | symbol | kind | target | disposition | notes |\n"
            "|---|---|---|---|---|---|\n"
            "| `crates/shared/scopekit-procfs/src/maps.rs:9` | `f` | `exact:from_kdev` | `-` | NOT reason | |\n"
            "\n"
            "## Test blankets\n"
            "\n"
            "| glob | disposition | notes |\n"
            "|---|---|---|\n"
        )
        with tempfile.TemporaryDirectory(prefix="identity-row-") as work:
            root = fixture_root(
                Path(work),
                ("scopekit-procfs", "src/maps.rs", code),
            )
            (root / "crates/shared/scopekit-identity/CALLERS.md").write_text(callers)
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("no live record", err)

    def test_glob_allowlist_hygiene(self):
        # The allowlist is sorted data: machine-readable reason
        # prefixes (NOBARE premises are re-verified at scan time)
        # plus the exact pinned star-item texts (any unpinned star
        # refuses as stale).
        allow = self.cc.GLOB_ALLOWLIST
        self.assertGreater(len(allow), 0)
        keys = list(allow)
        self.assertEqual(keys, sorted(keys))
        for rel, entry in allow.items():
            reason, pins = entry
            self.assertRegex(reason, r"^(NOBARE|VETTED): .+")
            self.assertNotIn("\n", reason)
            self.assertIsInstance(pins, tuple)
            self.assertGreater(len(pins), 0)
            for pin in pins:
                self.assertTrue(pin.startswith("use "))
                self.assertIn("*", pin)


MIRROR_HEAD = 'schema = 1\ncrate = "scopekit-identity"\n'


def mirror_problems(cc, old_text, copy_text, item="f", copy_item="f", extra=""):
    """check_mirrors problems for one row over two source texts."""
    with tempfile.TemporaryDirectory(prefix="identity-mirror-") as work:
        root = Path(work)
        lane = root / "crates/shared/scopekit-identity"
        (lane / "tests").mkdir(parents=True)
        (root / "src").mkdir()
        (root / "src/old.rs").write_text(old_text)
        (lane / "tests/copy.rs").write_text(copy_text)
        (lane / "MIRRORS.toml").write_text(
            MIRROR_HEAD
            + "[[mirrors]]\n"
            + 'old_file = "src/old.rs"\n'
            + f'item = "{item}"\n'
            + 'copy_file = "tests/copy.rs"\n'
            + f'copy_item = "{copy_item}"\n'
            + extra
            + 'state = "mirrored"\n'
        )
        # No CALLERS rows here, so a plain `fn` row always lacks its
        # PORTED row; that cross-check is not what these tests probe.
        return [
            problem
            for problem in cc.check_mirrors(str(root), [])
            if "is not a PORTED definition row" not in problem
        ]


def differs(problems):
    return any("frozen copy differs" in problem for problem in problems)


class MirrorLiteralTests(unittest.TestCase):
    """The mirror comparison keeps every literal's exact bytes.

    One twin per literal kind: the same item with one same-length byte
    changed inside the literal must red; the unchanged item must not.
    """

    @classmethod
    def setUpClass(cls):
        cls.cc = checker_module()

    def body(self, literal):
        return "fn f(path: &str) -> bool {\n    path.ends_with(%s)\n}\n" % literal

    def twin(self, good, bad):
        self.assertFalse(
            differs(mirror_problems(self.cc, self.body(good), self.body(good))),
            "an identical copy must stay green",
        )
        problems = mirror_problems(self.cc, self.body(good), self.body(bad))
        self.assertTrue(differs(problems), problems)

    def test_ordinary_string(self):
        self.twin('" (deleted)"', '" (deletee)"')

    def test_raw_string(self):
        self.twin('r" (deleted)"', 'r" (deletee)"')

    def test_raw_string_with_hashes_and_inner_quote(self):
        self.twin('r#" ("deleted") "#', 'r#" ("deletee") "#')

    def test_byte_string(self):
        self.twin('b" (deleted)"', 'b" (deletee)"')

    def test_raw_byte_string(self):
        self.twin('br" (deleted)"', 'br" (deletee)"')

    def test_char(self):
        self.twin("'a'", "'b'")

    def test_byte_char(self):
        self.twin("b'a'", "b'b'")

    def test_escape_sequences_are_exact(self):
        self.twin('"a\\"b"', '"a\\"c"')
        self.twin('"a\\nb"', '"a\\tb"')
        self.twin("'\\''", "'\\\\'")

    def test_comment_markers_inside_literals_are_data_not_comments(self):
        self.twin('"// tail"', '"/* tail"')
        self.twin('r"/* tail */ x"', 'r"/* tail */ y"')

    def test_literal_kind_swap_is_drift(self):
        # Same content, different literal kind: a str is not a byte str.
        problems = mirror_problems(self.cc, self.body('"ab"'), self.body('b"ab"'))
        self.assertTrue(differs(problems), problems)

    def test_only_comments_whitespace_and_visibility_are_normalized(self):
        old = "pub fn f() -> u8 {\n    // note\n    b'a' /* c */\n}\n"
        copy = "pub(crate) fn f() -> u8 { b'a' }\n"
        self.assertEqual(mirror_problems(self.cc, old, copy), [])

    def test_raw_string_holding_braces_and_quotes_does_not_unbalance_the_item(self):
        old = 'fn f() -> &\'static str {\n    r#"} { " "#\n}\nfn g() {}\n'
        copy = 'fn f() -> &\'static str {\n    r#"} { " "#\n}\nfn g() { 1 }\n'
        self.assertEqual(mirror_problems(self.cc, old, copy), [])
        bad = 'fn f() -> &\'static str {\n    r#"} { ! "#\n}\nfn g() {}\n'
        self.assertTrue(differs(mirror_problems(self.cc, old, bad)))

    def lexes_cleanly(self, code_with_marker):
        """Same code, different trailing comment: green; changed code: red.

        A literal the lexer mis-reads swallows the comment after it into
        a token, so a comment-only difference turns into false drift; the
        drift twin proves the code itself is still compared exactly.
        """
        old = "fn f() -> u8 {\n%s // note one\n    d\n}\n" % code_with_marker
        same = old.replace("note one", "note two")
        self.assertEqual(mirror_problems(self.cc, old, same), [])
        bad = old.replace("d\n}", "e\n}")
        self.assertTrue(differs(mirror_problems(self.cc, old, bad)))

    def test_raw_string_ending_in_a_backslash_swallows_nothing(self):
        self.lexes_cleanly('    let a = r"\\"; let d = 1;')
        self.lexes_cleanly('    let a = br#"\\"#; let d = 1;')

    def test_char_holding_a_quote_swallows_nothing(self):
        self.lexes_cleanly("    let c = '\"'; let d = 1;")
        self.lexes_cleanly("    let c = b'\"'; let d = 1;")

    def test_escaped_quote_does_not_close_the_string(self):
        self.lexes_cleanly('    let s = "a\\"b"; let d = 1;')
        self.lexes_cleanly("    let c = '\\''; let d = 1;")

    def test_trailing_comma_rewrap_is_normalized_but_a_literal_comma_is_not(self):
        one = "fn f() -> (u8, u8) { g(1, 2) }\n"
        wrapped = "fn f() -> (u8, u8) {\n    g(\n        1,\n        2,\n    )\n}\n"
        self.assertEqual(mirror_problems(self.cc, one, wrapped), [])
        lit = 'fn f() -> &\'static str { ",)" }\n'
        lit2 = 'fn f() -> &\'static str { ")" }\n'
        self.assertTrue(differs(mirror_problems(self.cc, lit, lit2)))

    def test_nested_block_comments_are_comments(self):
        old = "fn f() -> u8 { /* a /* b */ c */ 2 }\n"
        self.assertEqual(mirror_problems(self.cc, old, "fn f() -> u8 { 2 }\n"), [])

    def test_lifetimes_are_not_char_literals(self):
        old = "fn f<'a>(x: &'a [u8]) -> &'a [u8] { x }\n"
        self.assertEqual(mirror_problems(self.cc, old, old), [])
        other = "fn f<'b>(x: &'b [u8]) -> &'b [u8] { x }\n"
        self.assertTrue(differs(mirror_problems(self.cc, old, other)))


class MirrorKindRowTests(unittest.TestCase):
    """Whole-item rows (`trait`, `impl .. for ..`, `struct`, `enum`,
    `const`, `type`): a missing method, variant, derive, field or
    constant value reds; a declared rename is honored on the copy side only."""

    @classmethod
    def setUpClass(cls):
        cls.cc = checker_module()

    TRAIT = (
        "pub trait Probe {\n"
        "    fn plain(&self) -> bool;\n"
        "    fn checked(&self) -> Result<bool, String> { Ok(self.plain()) }\n"
        "    fn key(&self) -> Option<ObjectKey>;\n"
        "}\n"
    )

    def row(self, old, copy, item, copy_item=None, extra=""):
        return mirror_problems(self.cc, old, copy, item, copy_item or item, extra)

    def test_equal_trait_is_green(self):
        self.assertEqual(self.row(self.TRAIT, self.TRAIT, "trait Probe"), [])

    def test_a_dropped_default_method_reds(self):
        stale = self.TRAIT.replace(
            "    fn checked(&self) -> Result<bool, String> { Ok(self.plain()) }\n", ""
        )
        self.assertTrue(differs(self.row(self.TRAIT, stale, "trait Probe")))

    def test_a_changed_default_body_reds(self):
        changed = self.TRAIT.replace("Ok(self.plain())", "Ok(false)")
        self.assertTrue(differs(self.row(self.TRAIT, changed, "trait Probe")))

    def test_rename_applies_to_the_copy_side_only(self):
        copy = self.TRAIT.replace("ObjectKey", "MapsFileKey")
        self.assertTrue(differs(self.row(self.TRAIT, copy, "trait Probe")))
        self.assertEqual(
            self.row(
                self.TRAIT, copy, "trait Probe", extra='rename = ["MapsFileKey=ObjectKey"]\n'
            ),
            [],
        )
        # A rename must not rewrite the owner side: a copy that already
        # spells the owner's name still has to equal it.
        self.assertEqual(
            self.row(
                self.TRAIT, self.TRAIT, "trait Probe", extra='rename = ["MapsFileKey=ObjectKey"]\n'
            ),
            [],
        )

    def test_enum_variant_and_derive(self):
        old = "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum E {\n    A,\n    B(u64),\n}\n"
        self.assertEqual(self.row(old, old, "enum E"), [])
        self.assertTrue(differs(self.row(old, old.replace("    B(u64),\n", ""), "enum E")))
        self.assertTrue(differs(self.row(old, old.replace(", Copy", ""), "enum E")))
        # cfg/allow/doc attributes are not part of the item.
        gated = '#[cfg(feature = "identify")]\n/// doc\n' + old
        self.assertEqual(self.row(gated, old, "enum E"), [])

    def test_const_value_and_type(self):
        old = "pub const MAGIC: u64 = 0x794c_7630;\n"
        self.assertEqual(self.row(old, "const MAGIC: u64 = 0x794c_7630;\n", "const MAGIC"), [])
        self.assertTrue(differs(self.row(old, "pub const MAGIC: u64 = 0x794c_7631;\n", "const MAGIC")))
        self.assertTrue(differs(self.row(old, "pub const MAGIC: u32 = 0x794c_7630;\n", "const MAGIC")))

    def test_const_array_with_semicolon_in_the_type_ends_at_the_real_semicolon(self):
        old = "pub const A: [u8; 2] = [1, 2];\npub const B: u8 = 3;\n"
        copy = "pub const A: [u8; 2] = [1, 3];\npub const B: u8 = 3;\n"
        self.assertTrue(differs(self.row(old, copy, "const A")))
        self.assertEqual(self.row(old, old, "const B"), [])

    def test_impl_for_row_is_exact(self):
        old = "pub struct K;\nimpl Probe for K {\n    fn plain(&self) -> bool { true }\n}\n"
        bad = old.replace("true", "false")
        self.assertEqual(self.row(old, old, "impl Probe for K"), [])
        self.assertTrue(differs(self.row(old, bad, "impl Probe for K")))

    def test_missing_or_duplicate_item_is_a_problem_not_a_pass(self):
        problems = self.row(self.TRAIT, "pub struct Other;\n", "trait Probe")
        self.assertTrue(any("expected 1 trait Probe, found 0" in p for p in problems), problems)
        twice = self.TRAIT + self.TRAIT
        problems = self.row(self.TRAIT, twice, "trait Probe")
        self.assertTrue(any("found 2" in p for p in problems), problems)

    def test_kind_mismatch_between_item_and_copy_item(self):
        problems = self.row(self.TRAIT, self.TRAIT, "trait Probe", "fn Probe")
        self.assertTrue(problems, "a kind mismatch must be reported")
        other = "pub struct Probe;\n"
        problems = self.row(self.TRAIT, other, "trait Probe", "struct Probe")
        self.assertTrue(
            any("same kind of item" in problem for problem in problems), problems
        )


class CopyAnchorTests(unittest.TestCase):
    """`Copy of `Item` (`file:line`)` comments must name a real declaration."""

    @classmethod
    def setUpClass(cls):
        cls.cc = checker_module()

    def anchors(self, comment, old_text="pub fn thing() {}\n"):
        with tempfile.TemporaryDirectory(prefix="identity-anchor-") as work:
            root = Path(work)
            (root / "src").mkdir()
            (root / "src/old.rs").write_text(old_text)
            tests = root / "crates/shared/scopekit-identity/tests"
            tests.mkdir(parents=True)
            (tests / "t.rs").write_text(comment + "\nfn copy() {}\n")
            return self.cc.check_copy_anchors(str(root))

    def test_right_anchor_is_green(self):
        self.assertEqual(self.anchors("/// Copy of `thing` (`src/old.rs:1`)."), [])

    def test_wrong_line_reds(self):
        self.assertTrue(self.anchors("/// Copy of `thing` (`src/old.rs:40`)."))

    def test_wrong_file_reds(self):
        self.assertTrue(self.anchors("/// Copy of `thing` (`src/missing.rs:1`)."))

    def test_wrong_item_reds(self):
        self.assertTrue(self.anchors("/// Copy of `other` (`src/old.rs:1`)."))

    def test_the_main_run_reports_a_bad_anchor(self):
        with tempfile.TemporaryDirectory(prefix="identity-anchor-main-") as work:
            root = fixture_root(
                Path(work),
                extra_files={
                    "src/old.rs": "pub fn thing() {}\n",
                    "crates/shared/scopekit-identity/tests/t.rs": (
                        "/// Copy of `thing` (`src/old.rs:40`).\nfn copy() {}\n"
                    ),
                },
            )
            rc, out, err = run_checker(self.cc, root)
            self.assertEqual(rc, 1, out + err)
            self.assertIn("Copy of `thing` cites src/old.rs:40", err)

    def test_wrapped_anchor_is_read(self):
        self.assertTrue(self.anchors("/// Copy of `other`\n/// (`src/old.rs:1`)."))


if __name__ == "__main__":
    unittest.main()
