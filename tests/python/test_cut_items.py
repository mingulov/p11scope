#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Killing tests for scripts/dev/cut-items.py (F5; round 2 adds F2/F4).

Every lexical shape that has corrupted a cut (or could): strings with
braces and quotes, raw strings single-line and multiline, byte strings,
char literals versus lifetimes, line/block/nested comments, macro
bodies, nested functions, trait definitions and implementations, and
`pub(super)` text inside string literals. Span cases pin exact
(start, end, kind) triples; cut cases assert exact child text.
Round 2 adds the whole-inline-module interior rule (F2: only the moved
`mod` line widens) and the container-boundary refusal (F4).

The cutter resolves the cutscan helper itself and fails fast with the
build command when it is missing or stale; this suite never skips.
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# CUT_ITEMS overrides the cutter under test so the F3 mutation sweep can
# run this suite against a mutated copy; CUTSCAN overrides the scan
# helper everywhere (cutter invocations, the usage test, shim
# pass-throughs), so a binary built anywhere (e.g. --target-dir
# target/review) runs the whole suite. Default is the ignored in-tree
# build output; build cutscan once before running from a fresh checkout:
#   cargo build --locked --offline --manifest-path crates/devtools/cutscan/Cargo.toml
CUTTER = os.environ.get("CUT_ITEMS", str(ROOT / "scripts" / "dev" / "cut-items.py"))
CUT = [sys.executable, "-I", CUTTER]
REAL_CUTSCAN = Path(
    os.environ.get(
        "CUTSCAN",
        ROOT / "crates" / "devtools" / "cutscan" / "target" / "debug" / "cutscan",
    )
)


def load_cutter():
    """Import cut-items.py as a module (it is main-guarded)."""
    spec = importlib.util.spec_from_file_location("cut_items", CUTTER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_cut(*args, cwd=None, cutscan=None):
    env = None
    if cutscan is not None:
        env = dict(os.environ, CUTSCAN=str(cutscan))
    return subprocess.run(
        CUT + list(args),
        cwd=cwd or ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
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

    def test_container_boundary_cut_refused(self):
        # F4: `impl Named` is lines 37-40. Taking the header without the
        # close (or the close without the header) must refuse, not cut.
        for spans in ("[[37, 39]]", "[[38, 40]]"):
            bad = CUT_RECIPE.replace("[[38, 39]]", spans)
            (self.tree / "bad.toml").write_text(bad)
            done = run_cut("cut", "bad.toml", cwd=self.tree)
            self.assertNotEqual(done.returncode, 0, spans)
            combined = done.stderr.lower() + done.stdout.lower()
            self.assertIn("boundary", combined, spans)


WHOLE_MOD_ROOT = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>

mod existing;

use std::collections::HashMap;

mod outer {
    fn hidden() {}
    pub(super) fn raised() {}
}

fn stays() {}
"""

WHOLE_MOD_RECIPE = """\
schema = "p11scope-cut-items/1"
root = "src/modroot.rs"

[decl]
form = "plain"
after = "mod existing;"

[facade]
after = "use std::collections::HashMap;"

[[child]]
name = "whole"
vis = "pub(crate)"
vis_up = true
pub_super_to = "pub(in crate::shapes)"
spans = [[8, 11]]
"""

EXPECTED_WHOLE = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/modroot.rs

use super::*;

pub(super) mod outer {
    fn hidden() {}
    pub(super) fn raised() {}
}
"""


class RefusalsTest(unittest.TestCase):
    """Every cutter/scan refusal site (F3 class table) has a trigger."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tree = Path(self.tmp.name)
        (tree / "src").mkdir()
        (tree / "src" / "cutroot.rs").write_text(CUT_ROOT)
        (tree / "recipe.toml").write_text(CUT_RECIPE)
        self.tree = tree

    def tearDown(self):
        self.tmp.cleanup()

    def assert_refuses(self, done, needle):
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn(needle, (done.stderr + done.stdout).lower())

    def cut_bad_recipe(self, recipe_text):
        (self.tree / "bad.toml").write_text(recipe_text)
        return run_cut("cut", "bad.toml", cwd=self.tree)

    def test_bad_spdx_refused(self):
        root = CUT_ROOT.replace("//! SPDX-License-Identifier", "// no spdx", 1)
        (self.tree / "src" / "cutroot.rs").write_text(root)
        done = run_cut("cut", "recipe.toml", cwd=self.tree)
        self.assert_refuses(done, "spdx")

    def test_span_out_of_range_refused(self):
        bad = CUT_RECIPE.replace("[[38, 39]]", "[[38, 99]]")
        self.assert_refuses(self.cut_bad_recipe(bad), "out of range")

    def test_replace_absent_refused(self):
        anchor = "spans = [[8, 8], [12, 17], [19, 25], [27, 35]]"
        bad = CUT_RECIPE.replace(
            anchor, anchor + '\nreplace = [["THIS-TEXT-IS-ABSENT", "x"]]'
        )
        self.assert_refuses(self.cut_bad_recipe(bad), "found 0 times")

    def test_overwrite_refused(self):
        dest = self.tree / "src" / "cutroot" / "part.rs"
        dest.parent.mkdir(parents=True)
        dest.write_text("previous cut\n")
        done = run_cut("cut", "recipe.toml", cwd=self.tree)
        self.assert_refuses(done, "refusing to overwrite")

    def test_dup_anchor_refused(self):
        root = CUT_ROOT + "\nuse std::collections::HashMap;\n"
        (self.tree / "src" / "cutroot.rs").write_text(root)
        done = run_cut("cut", "recipe.toml", cwd=self.tree)
        self.assert_refuses(done, "want exactly once")

    def test_bad_form_refused(self):
        bad = CUT_RECIPE.replace('form = "plain"', 'form = "weird"')
        self.assert_refuses(self.cut_bad_recipe(bad), "want plain|path")

    def test_bad_child_name_refused(self):
        bad = CUT_RECIPE.replace('name = "part"', 'name = "Bad-Name"')
        self.assert_refuses(self.cut_bad_recipe(bad), "bad child name")

    def test_unwrap_attrs_refused(self):
        bad = CUT_RECIPE.replace(
            'name = "part"\n',
            'name = "part"\nunwrap = "fn top_private() {}"\nattrs = ["#[cfg(test)]"]\n',
        )
        self.assert_refuses(self.cut_bad_recipe(bad), "would duplicate")

    def test_missing_decl_after_refused(self):
        bad = CUT_RECIPE.replace(
            '[decl]\nform = "plain"\nafter = "mod existing;"', "[decl]\nform = \"plain\""
        )
        self.assert_refuses(self.cut_bad_recipe(bad), "need decl.after")

    def test_missing_facade_after_refused(self):
        bad = CUT_RECIPE.replace(
            '[facade]\nafter = "use std::collections::HashMap;"', "[facade]"
        )
        self.assert_refuses(self.cut_bad_recipe(bad), "need facade.after")

    def test_unit_cut_refused(self):
        # `with_nested` is lines 27-30; [27, 29] cuts its end off.
        # Part's [27, 35] span is dropped so only the scan refuses.
        bad = CUT_RECIPE.replace(", [27, 35]", "").replace("[[38, 39]]", "[[27, 29]]")
        self.assert_refuses(self.cut_bad_recipe(bad), "cuts through")

    def test_non_widened_child_spans_still_validated(self):
        # N4: `impl Named` is lines 37-40. A child without vis_up that
        # takes the header without the close must refuse, not cut.
        bad = CUT_RECIPE.replace(
            'no_facade = true\nvis_up = true\npub_super_to = "pub(in crate::shapes)"',
            "no_facade = true",
        ).replace("[[38, 39]]", "[[37, 39]]")
        self.assert_refuses(self.cut_bad_recipe(bad), "boundary")

    def test_members_misuse_refused(self):
        target = str(self.tree / "src" / "cutroot.rs")
        # A fn is not a member container.
        done = run_cut("members", target, "8", "8", cwd=self.tree)
        self.assert_refuses(done, "supports impl/trait/mod")
        # No item spans exactly the blank line 9.
        done = run_cut("members", target, "9", "9", cwd=self.tree)
        self.assert_refuses(done, "spans exactly")
        # `mod existing;` (line 4) is a declaration, not a block.
        done = run_cut("members", target, "4", "4", cwd=self.tree)
        self.assert_refuses(done, "not a block")

    def test_items_garbage_refused(self):
        target = self.tree / "src" / "garbage.rs"
        target.write_text("this is not rust {{{")
        done = run_cut("items", str(target), cwd=self.tree)
        self.assert_refuses(done, "cannot parse")

    def test_bad_schema_refused(self):
        bad = CUT_RECIPE.replace(
            'schema = "p11scope-cut-items/1"', 'schema = "bogus/0"'
        )
        self.assert_refuses(self.cut_bad_recipe(bad), "want schema")

    def test_missing_root_refused(self):
        bad = CUT_RECIPE.replace('root = "src/cutroot.rs"\n', "")
        self.assert_refuses(self.cut_bad_recipe(bad), "missing root")

    def test_no_children_refused(self):
        bad = CUT_RECIPE.replace("[[child]]", "[[renamed]]")
        self.assert_refuses(self.cut_bad_recipe(bad), "no [[child]] entries")

    def test_missing_cutscan_refused(self):
        done = run_cut(
            "cut", "recipe.toml", cwd=self.tree, cutscan="/nonexistent/cutscan"
        )
        self.assert_refuses(done, "missing")

    def test_cutscan_usage_error(self):
        done = subprocess.run(
            [str(REAL_CUTSCAN), "bogus"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("usage", (done.stderr + done.stdout).lower())


SHIM_PREAMBLE = """\
import json
import subprocess
import sys

real = {real!r}
done = subprocess.run([real, *sys.argv[1:]], capture_output=True, text=True)
data = json.loads(done.stdout)
"""


class CutscanShimTest(unittest.TestCase):
    """Corrupted scan answers must abort the cut, never apply (F3)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tree = Path(self.tmp.name)
        (tree / "src").mkdir()
        (tree / "src" / "cutroot.rs").write_text(CUT_ROOT)
        (tree / "recipe.toml").write_text(CUT_RECIPE)
        self.tree = tree

    def tearDown(self):
        self.tmp.cleanup()

    def write_shim(self, name, corrupt):
        shim = self.tree / name
        shim.write_text(
            f"#!{sys.executable}\n"
            + SHIM_PREAMBLE.format(real=str(REAL_CUTSCAN))
            + corrupt
            + 'print(json.dumps(data))\n'
        )
        shim.chmod(0o755)
        return shim

    def assert_cut_aborts(self, shim, needle):
        done = run_cut("cut", "recipe.toml", cwd=self.tree, cutscan=shim)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn(needle, (done.stderr + done.stdout).lower())

    def test_mismatched_edit_aborts(self):
        shim = self.write_shim("shim.py", 'data["edits"][0]["old"] = "MISMATCH"\n')
        self.assert_cut_aborts(shim, "changed under cutscan")

    def test_edit_past_end_aborts(self):
        shim = self.write_shim("shim.py", 'data["edits"][0]["line"] = 9999\n')
        self.assert_cut_aborts(shim, "edit past line")

    def test_scan_failure_propagates(self):
        shim = self.tree / "shim.py"
        shim.write_text(
            f"#!{sys.executable}\nimport sys\nsys.stderr.write('boom\\n')\nsys.exit(3)\n"
        )
        shim.chmod(0o755)
        self.assert_cut_aborts(shim, "failed")

    def test_bad_json_aborts(self):
        shim = self.tree / "shim.py"
        shim.write_text(f'#!{sys.executable}\nprint("not json")\n')
        shim.chmod(0o755)
        self.assert_cut_aborts(shim, "bad json")

    def test_negative_offset_refused(self):
        # N3 (Devin's payload): a negative byte offset must refuse at
        # the schema boundary, never reach Python slicing.
        shim = self.tree / "shim.py"
        payload = {"edits": [{"line": 8, "start": -1, "end": 1,
                               "old": "", "new": "X", "item": "bad"}]}
        shim.write_text(f"#!{sys.executable}\nimport json\nprint(json.dumps({payload!r}))\n")
        shim.chmod(0o755)
        self.assert_cut_aborts(shim, "malformed")

    def test_bool_and_reversed_offsets_refused(self):
        # N3: bool is an int subclass but never a valid offset; an
        # end before its start is likewise malformed.
        for edit in ({"line": True, "start": 0, "end": 0,
                      "old": "", "new": "X", "item": "bad"},
                     {"line": 8, "start": 5, "end": 2,
                      "old": "", "new": "X", "item": "bad"}):
            shim = self.tree / "shim.py"
            shim.write_text(
                f"#!{sys.executable}\nimport json\n"
                f"print(json.dumps({{'edits': [{edit!r}]}}))\n"
            )
            shim.chmod(0o755)
            self.assert_cut_aborts(shim, "malformed")

    def test_edit_past_end_of_line_refused(self):
        # N3: offsets beyond the target line's byte length refuse after
        # the line is read (line 8 is 19 bytes).
        shim = self.tree / "shim.py"
        edit = {"line": 8, "start": 0, "end": 99,
                "old": "", "new": "X", "item": "bad"}
        shim.write_text(
            f"#!{sys.executable}\nimport json\n"
            f"print(json.dumps({{'edits': [{edit!r}]}}))\n"
        )
        shim.chmod(0o755)
        done = run_cut("cut", "recipe.toml", cwd=self.tree, cutscan=shim)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        combined = done.stderr.lower() + done.stdout.lower()
        self.assertIn("past end of line", combined)

    def test_malformed_span_rows_refused(self):
        # N3: items/members rows validate spans and types too.
        bad_item = {"start": 0, "end": 8, "kind": "fn", "name": "x",
                    "vis": "", "cfg": [], "first": "fn"}
        target = str(self.tree / "src" / "cutroot.rs")
        shim = self.tree / "shim.py"
        shim.write_text(
            f"#!{sys.executable}\nimport json\n"
            f"print(json.dumps({{'items': [{bad_item!r}]}}))\n"
        )
        shim.chmod(0o755)
        done = run_cut("items", target, cwd=self.tree, cutscan=shim)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("malformed", (done.stderr + done.stdout).lower())
        bad_member = {"start": 38, "end": 37, "kind": "fn", "name": "m",
                      "vis": "", "cfg": [], "first": "fn"}
        shim.write_text(
            f"#!{sys.executable}\nimport json\n"
            f"print(json.dumps({{'members': [{bad_member!r}]}}))\n"
        )
        done = run_cut("members", target, "37", "40", cwd=self.tree,
                       cutscan=shim)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("malformed", (done.stderr + done.stdout).lower())

    def test_ghost_span_past_end_of_file_refused(self):
        # N3 (Devin's payload): a shimmed items row for lines 99-100
        # of a one-line file must refuse at the file-length bound.
        target = self.tree / "src" / "one.rs"
        target.write_text("fn one() {}\n")
        ghost = {"start": 99, "end": 100, "kind": "fn", "name": "ghost",
                 "vis": "", "cfg": [], "first": "fn"}
        shim = self.tree / "shim.py"
        shim.write_text(
            f"#!{sys.executable}\nimport json\n"
            f"print(json.dumps({{'items': [{ghost!r}]}}))\n"
        )
        shim.chmod(0o755)
        done = run_cut("items", str(target), cwd=self.tree, cutscan=shim)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("past end of file", (done.stderr + done.stdout).lower())

    def test_malformed_success_record_aborts(self):
        # N2: well-formed JSON with the wrong schema ({} or a false ok)
        # must refuse, not satisfy the boundary check. All children are
        # non-vis_up so the first scan call is `check`, pinning that
        # path's schema (not widen's).
        bad = CUT_RECIPE.replace("vis_up = true\n", "").replace(
            "[[38, 39]]", "[[37, 39]]"
        )
        (self.tree / "bad.toml").write_text(bad)
        for payload in ("{}", '{"ok": false}'):
            shim = self.tree / "shim.py"
            shim.write_text(f"#!{sys.executable}\nprint({payload!r})\n")
            shim.chmod(0o755)
            done = run_cut("cut", "bad.toml", cwd=self.tree, cutscan=shim)
            self.assertNotEqual(done.returncode, 0, payload)
            combined = done.stderr.lower() + done.stdout.lower()
            self.assertIn("malformed", combined, payload)


EXTERN_ROOT = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>

mod existing;

use std::collections::HashMap;

extern "C" fn foreign() {}

fn stays() {}
"""

EXTERN_RECIPE = """\
schema = "p11scope-cut-items/1"
root = "src/externroot.rs"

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
spans = [[8, 8]]
"""

EXPECTED_EXTERN = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/externroot.rs

use super::*;

pub(super) extern "C" fn foreign() {}
"""


class ExternFnTest(unittest.TestCase):
    def test_extern_fn_widens_before_abi(self):
        # Seaglass F1: the visibility inserts before `extern`, not
        # between the ABI and `fn` (which would not parse).
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "src").mkdir()
            (tree / "src" / "externroot.rs").write_text(EXTERN_ROOT)
            (tree / "recipe.toml").write_text(EXTERN_RECIPE)
            done = run_cut("cut", "recipe.toml", cwd=tree)
            self.assertEqual(done.returncode, 0, done.stderr)
            part = tree / "src" / "externroot" / "part.rs"
            self.assertTrue(part.exists())
            self.assertEqual(part.read_text(), EXPECTED_EXTERN)


class SchemaValidationTest(unittest.TestCase):
    """Exhaustive schema checks, including the mods rows the cutter
    never queries (N3: every subcommand validates types and ranges)."""

    GOOD_EDIT = {"line": 8, "start": 0, "end": 0, "old": "",
                 "new": "pub(super) ", "item": "fn f"}
    GOOD_UNIT = {"start": 8, "end": 8, "kind": "fn", "name": "f",
                 "vis": "", "cfg": ["test"], "first": "fn f() {}"}
    GOOD_MOD = {"name": "m", "path": None, "line": 4}

    def check(self, command, data):
        load_cutter().check_schema(command, data)

    def test_valid_records_pass(self):
        self.check("widen", {"edits": [dict(self.GOOD_EDIT)]})
        self.check("widen", {"edits": []})
        self.check("items", {"items": [dict(self.GOOD_UNIT)]})
        self.check("members", {"members": [dict(self.GOOD_UNIT)]})
        self.check("mods", {"mods": [dict(self.GOOD_MOD)]})
        self.check("mods", {"mods": [{"name": "m", "path": "x.rs",
                                      "line": 4}]})
        self.check("check", {"ok": True})
        self.check("depcheck", {"ok": True, "files": 439})
        self.check("depcheck", {"ok": True, "files": 1})

    def test_malformed_records_refuse(self):
        bad = [
            ("widen", {}),
            ("widen", {"edits": [{"line": 8}]}),
            ("widen", {"edits": [dict(self.GOOD_EDIT, line=0)]}),
            ("widen", {"edits": [dict(self.GOOD_EDIT, line=True)]}),
            ("widen", {"edits": [dict(self.GOOD_EDIT, start=-1)]}),
            ("widen", {"edits": [dict(self.GOOD_EDIT, start=2, end=1)]}),
            ("widen", {"edits": [dict(self.GOOD_EDIT, old=5)]}),
            ("widen", {"edits": [dict(self.GOOD_EDIT, new=None)]}),
            ("widen", {"edits": [dict(self.GOOD_EDIT, extra=1)]}),
            ("widen", {"edits": [dict(self.GOOD_EDIT)], "ok": True}),
            ("items", {"items": [dict(self.GOOD_UNIT, start=0)]}),
            ("items", {"items": [dict(self.GOOD_UNIT, end=7)]}),
            ("items", {"items": [dict(self.GOOD_UNIT, kind=7)]}),
            ("items", {"items": [dict(self.GOOD_UNIT, cfg="test")]}),
            ("items", {"items": [dict(self.GOOD_UNIT, cfg=[1])]}),
            ("members", {"members": [dict(self.GOOD_UNIT, first=9)]}),
            ("mods", {"mods": [dict(self.GOOD_MOD, line=0)]}),
            ("mods", {"mods": [dict(self.GOOD_MOD, path=7)]}),
            ("mods", {"mods": [dict(self.GOOD_MOD, name=None)]}),
            ("check", {}),
            ("check", {"ok": False}),
            ("check", {"ok": 1}),
            ("depcheck", {}),
            ("depcheck", {"ok": True}),
            ("depcheck", {"ok": False, "files": 3}),
            ("depcheck", {"ok": 1, "files": 3}),
            ("depcheck", {"ok": True, "files": 0}),
            ("depcheck", {"ok": True, "files": -1}),
            ("depcheck", {"ok": True, "files": True}),
            ("depcheck", {"ok": True, "files": "3"}),
            ("bogus", {"ok": True}),
        ]
        for command, data in bad:
            with self.subTest(command=command, data=data):
                with self.assertRaises(SystemExit) as raised:
                    self.check(command, data)
                message = str(raised.exception).lower()
                if command == "bogus":
                    self.assertIn("no success schema", message)
                else:
                    self.assertIn("malformed", message)

    def test_spans_bounded_to_file(self):
        # N3: items/members rows are bounded to the scanned file's
        # last line; a row ending exactly there passes.
        bound = load_cutter().check_spans_within
        at_edge = [dict(self.GOOD_UNIT, start=1, end=9)]
        bound("items", at_edge, 9)
        bound("members", at_edge, 9)
        bound("items", [], 1)
        for command in ("items", "members"):
            with self.subTest(command=command):
                ghost = [dict(self.GOOD_UNIT, start=99, end=100)]
                with self.assertRaises(SystemExit) as raised:
                    bound(command, ghost, 1)
                self.assertIn("past end of file", str(raised.exception))


class WholeInlineModuleTest(unittest.TestCase):
    def test_only_the_moved_mod_line_widens(self):
        # F2 (Devin's shape): the whole inline module moves, so its
        # interior keeps its nesting and widens nothing; only the `mod`
        # declaration itself takes the cross-file visibility.
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "src").mkdir()
            (tree / "src" / "modroot.rs").write_text(WHOLE_MOD_ROOT)
            (tree / "recipe.toml").write_text(WHOLE_MOD_RECIPE)
            done = run_cut("cut", "recipe.toml", cwd=tree)
            self.assertEqual(done.returncode, 0, done.stderr)
            whole = tree / "src" / "modroot" / "whole.rs"
            self.assertTrue(whole.exists())
            self.assertEqual(whole.read_text(), EXPECTED_WHOLE)


EOF_ROOT = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
fn production() {}

#[cfg(test)]
mod tests {
    #[test]
    fn moved() {}
}
"""

EOF_RECIPE = """\
schema = "p11scope-cut-items/1"
root = "src/eofroot.rs"

[decl]
form = "plain"
after = "<EOF>"

[[child]]
name = "tests"
spans = [[5, 9]]
strip_last = 1
replace = [["#[cfg(test)]\\nmod tests {\\n", ""]]
no_facade = true
use_super = false
attrs = ["#[cfg(test)]"]
"""

EXPECTED_EOF_ROOT = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
fn production() {}

#[cfg(test)]
mod tests;
"""

EXPECTED_EOF_CHILD = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/eofroot.rs

    #[test]
    fn moved() {}
"""


class EofDeclTest(unittest.TestCase):
    def test_tests_out_decl_appends_at_end(self):
        # M1.1b shape: the whole test module moves (body-only spans
        # cannot take the closing brace without its header), the
        # opener strips via exactly-once replace, and the declaration
        # appends after all production code so first-occurrence
        # production cuts keep working.
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "src").mkdir()
            (tree / "src" / "eofroot.rs").write_text(EOF_ROOT)
            (tree / "recipe.toml").write_text(EOF_RECIPE)
            done = run_cut("cut", "recipe.toml", cwd=tree)
            self.assertEqual(done.returncode, 0, done.stderr)
            root = tree / "src" / "eofroot.rs"
            self.assertEqual(root.read_text(), EXPECTED_EOF_ROOT)
            child = tree / "src" / "eofroot" / "tests.rs"
            self.assertTrue(child.exists())
            self.assertEqual(child.read_text(), EXPECTED_EOF_CHILD)


APPEND_ROOT = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>

mod part;

use self::part::*;

fn stays() {}

fn moves_out() {}

struct MovesToo;
"""

APPEND_CHILD = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/approot.rs

use super::*;

fn already_there() {}
"""

APPEND_RECIPE = """\
schema = "p11scope-cut-items/1"
root = "src/approot.rs"

[facade]
after = "use self::part::*;"

[[child]]
name = "part"
append = true
no_decl = true
no_facade = true
vis_up = true
spans = [[10, 10], [12, 12]]
"""

EXPECTED_APPEND_CHILD = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/approot.rs

use super::*;

fn already_there() {}


pub(super) fn moves_out() {}


pub(super) struct MovesToo;
"""

EXPECTED_APPEND_ROOT = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>

mod part;

use self::part::*;

fn stays() {}


"""

SPLIT_PARENT = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>

mod mid;

use self::mid::*;
"""

SPLIT_MID = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/parent.rs

use super::*;

impl Engine {
    fn stays(&self) {}

    fn moves(&self) {}
}
"""

SPLIT_RECIPE = """\
schema = "p11scope-cut-items/1"
root = "src/mid.rs"
facade_root = "src/parent.rs"

[decl]
form = "plain"
after = "mod mid;"

[facade]
after = "use self::mid::*;"

[[child]]
name = "leaf"
file = "src/leaf.rs"
header = ["impl Engine {"]
footer = ["}"]
vis_up = true
spans = [[10, 10]]
"""

EXPECTED_SPLIT_PARENT = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>

mod mid;

mod leaf;

use self::mid::*;

use self::leaf::*;
"""

EXPECTED_SPLIT_MID = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/parent.rs

use super::*;

impl Engine {
    fn stays(&self) {}

}
"""

EXPECTED_SPLIT_LEAF = """\
//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Test <t@t.t>
//! split-from: src/parent.rs

use super::*;

impl Engine {

    pub(super) fn moves(&self) {}

}
"""


class AppendTest(unittest.TestCase):
    def test_append_adds_spans_without_header_or_decl(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "src").mkdir()
            (tree / "src" / "approot.rs").write_text(APPEND_ROOT)
            (tree / "src" / "approot").mkdir()
            (tree / "src" / "approot" / "part.rs").write_text(APPEND_CHILD)
            (tree / "recipe.toml").write_text(APPEND_RECIPE)
            done = run_cut("cut", "recipe.toml", cwd=tree)
            self.assertEqual(done.returncode, 0, done.stderr)
            child = tree / "src" / "approot" / "part.rs"
            self.assertEqual(child.read_text(), EXPECTED_APPEND_CHILD)
            root = tree / "src" / "approot.rs"
            self.assertEqual(root.read_text(), EXPECTED_APPEND_ROOT)

    def test_append_to_missing_file_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "src").mkdir()
            (tree / "src" / "approot.rs").write_text(APPEND_ROOT)
            (tree / "recipe.toml").write_text(APPEND_RECIPE)
            done = run_cut("cut", "recipe.toml", cwd=tree)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("append to missing", done.stderr)

    def test_same_run_create_then_append_chains(self):
        recipe = """\
schema = "p11scope-cut-items/1"
root = "src/approot.rs"

[decl]
form = "plain"
after = "mod part;"

[facade]
after = "use self::part::*;"

[[child]]
name = "fresh"
vis_up = true
spans = [[10, 10]]

[[child]]
name = "fresh_more"
file = "src/approot/fresh.rs"
append = true
no_decl = true
no_facade = true
vis_up = true
spans = [[12, 12]]
"""
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "src").mkdir()
            (tree / "src" / "approot.rs").write_text(APPEND_ROOT)
            (tree / "recipe.toml").write_text(recipe)
            done = run_cut("cut", "recipe.toml", cwd=tree)
            self.assertEqual(done.returncode, 0, done.stderr)
            child = tree / "src" / "approot" / "fresh.rs"
            text = child.read_text()
            self.assertIn("pub(super) fn moves_out() {}", text)
            self.assertIn("pub(super) struct MovesToo;", text)
            self.assertLess(
                text.index("moves_out"), text.index("MovesToo"))

    def test_no_decl_without_append_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "src").mkdir()
            (tree / "src" / "approot.rs").write_text(APPEND_ROOT)
            recipe = APPEND_RECIPE.replace("append = true\n", "")
            (tree / "recipe.toml").write_text(recipe)
            done = run_cut("cut", "recipe.toml", cwd=tree)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("no_decl without append", done.stderr)


class FacadeRootTest(unittest.TestCase):
    def test_split_decl_and_facade_land_in_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "src").mkdir()
            (tree / "src" / "parent.rs").write_text(SPLIT_PARENT)
            (tree / "src" / "mid.rs").write_text(SPLIT_MID)
            (tree / "recipe.toml").write_text(SPLIT_RECIPE)
            done = run_cut("cut", "recipe.toml", cwd=tree)
            self.assertEqual(done.returncode, 0, done.stderr)
            parent = tree / "src" / "parent.rs"
            self.assertEqual(parent.read_text(), EXPECTED_SPLIT_PARENT)
            mid = tree / "src" / "mid.rs"
            self.assertEqual(mid.read_text(), EXPECTED_SPLIT_MID)
            leaf = tree / "src" / "leaf.rs"
            self.assertTrue(leaf.exists())
            self.assertEqual(leaf.read_text(), EXPECTED_SPLIT_LEAF)


if __name__ == "__main__":
    unittest.main()
