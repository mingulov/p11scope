#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Killing tests for scripts/dev/cut-items.py (F5).

Every lexical shape that has corrupted a cut (or could): strings with
braces and quotes, raw strings single-line and multiline, byte strings,
char literals versus lifetimes, line/block/nested comments, macro
bodies, nested functions, trait definitions and implementations, and
`pub(super)` text inside string literals. Span cases pin exact
(start, end, kind) triples; cut cases assert exact child text.

The cutter resolves the cutscan helper itself and fails fast with the
build command when it is missing or stale; this suite never skips.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CUT = [sys.executable, "-I", str(ROOT / "scripts" / "dev" / "cut-items.py")]


def run_cut(*args, cwd=None):
    return subprocess.run(
        CUT + list(args),
        cwd=cwd or ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def items_of(path):
    done = run_cut("items", str(path))
    assert done.returncode == 0, done.stderr
    rows = []
    for line in done.stdout.splitlines():
        if not line or line.startswith("#"):
            continue
        span, _size, kind, name, _vis, _cfg, _notes = line.split("\t")
        start, end = span.split("-")
        rows.append((int(start), int(end), kind, name))
    return rows


def members_of(path, start, end):
    done = run_cut("members", str(path), str(start), str(end))
    assert done.returncode == 0, done.stderr
    rows = []
    for line in done.stdout.splitlines():
        if not line or line.startswith("#"):
            continue
        span, _size, kind, name, _vis, _cfg, _notes = line.split("\t")
        first, last = span.split("-")
        rows.append((int(first), int(last), kind, name))
    return rows


SHAPES = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! Module docs.

// Comment with { brace } and "quote" and mod fake;
fn alpha() {
    let open = "{";
    let c = '}';
    let s = "a;b"; // trailing comment
    let ch = 'x';
    let tick = '\\'';
    let q = "a\\"b";
}

/// Doc with `mod fake2;` text.
pub(crate) struct Beta {
    field: u32,
}

/* Block with
   mod fake3;
   nested /* inner */ tail */
const GAMMA: &str = "x";

fn raw_holder<'a>(x: &'a str) -> &'a str {
    let text = r#"
mod fake4;
{"key": "value"}
"#;
    let path = r"C:\\temp";
    let b = b"x";
    let bc = b'y';
    let _ = (x, text, path, b, bc);
    x
}

macro_rules! gen {
    ($n:ident) => { fn $n() {} };
}

gen!(made);

fn omega() {}
"""


class ItemsShapesTest(unittest.TestCase):
    def test_braces_quotes_comments_do_not_move_spans(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "shapes.rs"
            target.write_text(SHAPES)
            rows = items_of(target)
        by_name = {name: (start, end, kind) for start, end, kind, name in rows}
        self.assertEqual(by_name.get("alpha"), (5, 13, "fn"))
        self.assertEqual(by_name.get("Beta"), (15, 18, "struct"))
        # The freestanding /* */ block is not trivia the cutter moves;
        # it stays behind while the item span stays exact.
        self.assertEqual(by_name.get("GAMMA"), (23, 23, "const"))
        self.assertEqual(by_name.get("raw_holder"), (25, 35, "fn"))
        self.assertEqual(by_name.get("omega"), (43, 43, "fn"))

    def test_macro_definition_and_invocation_are_items(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "shapes.rs"
            target.write_text(SHAPES)
            rows = items_of(target)
        macro_rows = [(s, e) for s, e, kind, _ in rows if kind == "macro_rules"]
        self.assertIn((37, 39), macro_rows)
        invocation_rows = [(s, e) for s, e, kind, _ in rows if kind == "macro"]
        self.assertIn((41, 41), invocation_rows)


KINDS = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>

fn a() {}
pub(crate) fn b() {}
pub(super) fn c() {}
pub fn d() {}

struct S;
enum E { V }
union U { f: u32 }
trait T {}
impl S {}
mod m;
mod n {}
use std::fmt::Debug as _;
const C: u32 = 1;
static ST: u32 = 2;
type A = u32;
extern "C" {}
macro_rules! mm { () => {}; }
#[cfg(test)]
fn gated() {}
"""


class ItemsKindsTest(unittest.TestCase):
    def test_every_kind_classified(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "kinds.rs"
            target.write_text(KINDS)
            done = run_cut("items", str(target))
            self.assertEqual(done.returncode, 0, done.stderr)
            got = {}
            for line in done.stdout.splitlines():
                if not line or line.startswith("#"):
                    continue
                _span, _size, kind, name, vis, cfg, _notes = line.split("\t")
                got[name] = (kind, vis, cfg)
        rows_list = [
            (kind, name)
            for _s, _e, kind, name, _v, _c, _n in [
                line.split("\t")
                for line in done.stdout.splitlines()
                if line and not line.startswith("#")
            ]
        ]
        self.assertIn(("struct", "S"), rows_list)
        self.assertIn(("impl", "S"), rows_list)
        self.assertEqual(got["a"], ("fn", "-", "-"))
        self.assertEqual(got["b"], ("fn", "pub(crate)", "-"))
        self.assertEqual(got["c"], ("fn", "pub(super)", "-"))
        self.assertEqual(got["d"], ("fn", "pub", "-"))
        self.assertEqual(got["E"], ("enum", "-", "-"))
        self.assertEqual(got["U"], ("union", "-", "-"))
        self.assertEqual(got["T"], ("trait", "-", "-"))
        self.assertEqual(got["m"], ("mod", "-", "-"))
        self.assertEqual(got["n"], ("mod", "-", "-"))
        self.assertEqual(got["C"], ("const", "-", "-"))
        self.assertEqual(got["ST"], ("static", "-", "-"))
        self.assertEqual(got["A"], ("type", "-", "-"))
        self.assertEqual(got["gated"], ("fn", "-", "#[cfg(test)]"))
        kinds = {kind for kind, _, _ in got.values()}
        self.assertIn("impl", kinds)
        self.assertIn("use", kinds)
        self.assertIn("extern", kinds)
        self.assertIn("macro_rules", kinds)


MEMBERS = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>

struct S;

impl S {
    fn one(&self) {}

    /// Doc.
    pub(crate) fn two(&self) -> u32 {
        let f = |x: u32| x + 1;
        fn nested() -> u32 {
            7
        }
        f(nested())
    }

    const LIMIT: u32 = 4;
}

trait T {
    type Out;
    fn required(&self);
    fn provided(&self) {}
}

mod inner {
    fn hid() {}
}
"""


class MembersTest(unittest.TestCase):
    def test_impl_trait_mod_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "memb.rs"
            target.write_text(MEMBERS)
            impl_rows = members_of(target, 6, 19)
            trait_rows = members_of(target, 21, 25)
            mod_rows = members_of(target, 27, 29)
        self.assertEqual(
            [(s, e, k, n) for s, e, k, n in impl_rows],
            [
                (7, 7, "fn", "one"),
                (9, 16, "fn", "two"),
                (18, 18, "const", "LIMIT"),
            ],
        )
        self.assertEqual(
            [(s, e, k, n) for s, e, k, n in trait_rows],
            [
                (22, 22, "type", "Out"),
                (23, 23, "fn", "required"),
                (24, 24, "fn", "provided"),
            ],
        )
        self.assertEqual(mod_rows, [(28, 28, "fn", "hid")])


CUT_ROOT = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>

mod existing;

use std::collections::HashMap;

fn top_private() {}

pub(crate) fn top_shared() {}

struct Named {
    field: u32,
    pub(crate) seen: u32,
}

struct Tupled(u32);

trait Quacks {
    fn quack(&self);
}

impl Quacks for Named {
    fn quack(&self) {}
}

fn with_nested() {
    fn nested() {}
    nested();
}

fn with_string() {
    let s = "pub(super) fn fake() {}";
    let _ = s;
}

impl Named {
    fn method_private(&self) {}
    const CAP: u32 = 1;
}
"""

CUT_RECIPE = """\
schema = "p11scope-cut-items/1"
root = "src/cutroot.rs"

[decl]
form = "plain"
after = "mod existing;"

[facade]
after = "use std::collections::HashMap;"

[[child]]
name = "part"
vis = "pub(crate)"
vis_up = true
pub_super_to = "pub(in crate::shapes)"
spans = [[8, 8], [12, 17], [19, 25], [27, 35]]

[[child]]
name = "methods"
no_facade = true
vis_up = true
pub_super_to = "pub(in crate::shapes)"
header = ["impl Named {"]
footer = ["}"]
spans = [[38, 39]]
"""

EXPECTED_PART = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/cutroot.rs

use super::*;

pub(super) fn top_private() {}


pub(super) struct Named {
    pub(super) field: u32,
    pub(crate) seen: u32,
}

pub(super) struct Tupled(pub(super) u32);


pub(super) trait Quacks {
    fn quack(&self);
}

impl Quacks for Named {
    fn quack(&self) {}
}


pub(super) fn with_nested() {
    fn nested() {}
    nested();
}

pub(super) fn with_string() {
    let s = "pub(super) fn fake() {}";
    let _ = s;
}
"""

EXPECTED_METHODS = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/cutroot.rs

use super::*;

impl Named {

    pub(super) fn method_private(&self) {}
    pub(super) const CAP: u32 = 1;

}
"""


class CutWideningTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tree = Path(self.tmp.name)
        (tree / "src").mkdir()
        (tree / "src" / "cutroot.rs").write_text(CUT_ROOT)
        (tree / "recipe.toml").write_text(CUT_RECIPE)
        self.tree = tree

    def tearDown(self):
        self.tmp.cleanup()

    def test_private_items_widen_and_syntax_is_respected(self):
        done = run_cut("cut", "recipe.toml", cwd=self.tree)
        self.assertEqual(done.returncode, 0, done.stderr)
        part = self.tree / "src" / "cutroot" / "part.rs"
        self.assertTrue(part.exists())
        self.assertEqual(part.read_text(), EXPECTED_PART)

    def test_impl_piece_wraps_and_widens_members(self):
        done = run_cut("cut", "recipe.toml", cwd=self.tree)
        self.assertEqual(done.returncode, 0, done.stderr)
        methods = self.tree / "src" / "cutroot" / "methods.rs"
        self.assertTrue(methods.exists())
        self.assertEqual(methods.read_text(), EXPECTED_METHODS)

    def test_root_keeps_decl_facade_and_unmoved(self):
        done = run_cut("cut", "recipe.toml", cwd=self.tree)
        self.assertEqual(done.returncode, 0, done.stderr)
        root = (self.tree / "src" / "cutroot.rs").read_text()
        self.assertIn("mod part;", root)
        self.assertIn("mod methods;", root)
        self.assertIn("pub(crate) use self::part::*;", root)
        self.assertNotIn("use self::methods::*;", root)
        self.assertIn("pub(crate) fn top_shared()", root)
        self.assertNotIn("top_private", root)
        self.assertNotIn("struct Named", root)

    def test_dry_run_writes_nothing(self):
        done = run_cut("cut", "recipe.toml", "--dry-run", cwd=self.tree)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse((self.tree / "src" / "cutroot").exists())

    def test_overlapping_spans_rejected(self):
        bad = CUT_RECIPE.replace("[[38, 39]]", "[[8, 10]]")
        (self.tree / "bad.toml").write_text(bad)
        done = run_cut("cut", "bad.toml", cwd=self.tree)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("overlap", done.stderr.lower() + done.stdout.lower())


if __name__ == "__main__":
    unittest.main()
