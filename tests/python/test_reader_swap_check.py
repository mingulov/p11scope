#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Unit and end-to-end tests for `scripts/dev/reader-swap-check.py` (fix 2).

Inventory-scan coverage (named item cuts, mod/item distinction,
whitespace-tolerant and unparseable includes), unit coverage of the
exact-set matching helpers against synthetic inputs (calling the real
functions, never recomputing answers), and end-to-end swap-set cases
over scratch git repos driving the real `cmd_check` (real git, real
inventory load, `rsc.ROOT` pointed at the scratch repo). The e2e cases
are the mutant sweep for the checker: omitted swaps, direct and
indirect out-of-scope substitutions, wrong families, unresolvable
helpers and dirty bases all exit nonzero.
"""

import argparse
import contextlib
import importlib.util
import io
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "reader_swap_check", ROOT / "scripts/dev/reader-swap-check.py"
)
rsc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rsc)


class NamedItemScanTests(unittest.TestCase):
    def test_named_item_span_cut_is_inventoried(self):
        # Finding #4 shape: engine_tests.rs:891-904 style named boundaries.
        content = (
            'fn test_body() {\n'
            '    let run = include_str!("run.rs");\n'
            '    let profile = run.split_once("fn capture_profile(").unwrap().1;\n'
            '    let profile = profile.split_once("fn capture_trace(").unwrap().0;\n'
            '}\n'
        )
        rows = [row for row in rsc._scan_rust_file(content) if row[1] == "item_cut"]
        targets = sorted(row[2] for row in rows)
        self.assertIn("fn capture_profile(", targets)
        self.assertIn("fn capture_trace(", targets)

    def test_mod_marker_is_not_an_item_cut(self):
        content = 'let p = source.split_once("#[cfg(test)]\\nmod tests").unwrap().0;\n'
        rows = [row for row in rsc._scan_rust_file(content) if row[1] == "item_cut"]
        self.assertEqual(rows, [])
        mod_rows = [row for row in rsc._scan_rust_file(content) if row[1] == "mod_tests_cut"]
        self.assertEqual(len(mod_rows), 1)


class IncludeSpellingTests(unittest.TestCase):
    def test_whitespace_and_multiline_spellings_counted(self):
        content = (
            'fn a() { let x = include_str!("a.rs"); }\n'
            'fn b() { let x = include_str!(  "b.rs"  ); }\n'
            'fn c() { let x = include_str!(\n    "c.rs"\n); }\n'
        )
        include_rows = sorted(
            (line, target) for (line, form, target) in rsc._scan_rust_file(content)
            if form == "include_str_rs" and target
        )
        self.assertEqual(
            include_rows, [(1, "a.rs"), (2, "b.rs"), (4, "c.rs")]
        )

    def test_unparseable_include_panics_like_syn(self):
        content = 'fn a() { let x = include_str!(concat!("a", ".rs")); }\n'
        with self.assertRaises(AssertionError) as ctx:
            rsc._scan_rust_file(content)
        self.assertIn("unparseable include_str! invocation", str(ctx.exception))

    def test_canonical_concat_forms_mirror_syn(self):
        # R16 non-.rs and OUT_DIR forms are ignored (no row), exactly
        # like the syn side; R16 .rs panics (swap it instead).
        ignored = (
            'fn a() { let x = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/d/x.txt")); }\n'
            'fn b() { let x = include_str!(concat!(env!("OUT_DIR"), "/g.rs")); }\n'
            'fn c() { let x = include_bytes!("pic.png"); }\n'
            'fn d() { let x = include_bytes!("q.rs"); }\n'
        )
        rows = [
            row for row in rsc._scan_rust_file(ignored) if row[1] == "include_str_rs"
        ]
        self.assertEqual(rows, [(4, "include_str_rs", "q.rs")])
        bad = 'fn a() { let x = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/s/q.rs")); }\n'
        with self.assertRaises(AssertionError) as ctx:
            rsc._scan_rust_file(bad)
        self.assertIn("R16 manifest-relative include of .rs", str(ctx.exception))

    def test_embedded_drivers_yield_review_rows_not_panics(self):
        # Embedded bodies have no syn counterpart: unresolvable
        # includes row for review instead of panicking.
        content = (
            'fn f() {\n'
            '    let x = include_str!(concat!(env!("CARGO_MANIFEST_DIR")));\n'
            '    let y = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/s/q.rs"));\n'
            '}\n'
        )
        rows = [
            row
            for row in rsc._scan_rust_file(content, _embedded=True)
            if row[1] == "include_str_rs"
        ]
        self.assertEqual(rows, [(2, "include_str_rs", ""), (3, "include_str_rs", "/s/q.rs")])

    def test_quoted_fixture_code_yields_no_include_row(self):
        # collect.rs shape: fixture code quoted in a string literal is
        # not a reader (the syn pass sees a literal, never a call).
        content = (
            'fn f() {\n'
            '    let fixture = "fn g() {\\n    include_str!(\\"../x\\")\\n}\\n";\n'
            '    let verb = r#"let _m = read("src/q.rs")"#;\n'
            '}\n'
        )
        rows = rsc._scan_rust_file(content)
        self.assertEqual(
            [row for row in rows if row[1] in ("include_str_rs", "rs_literal")],
            [],
        )

    def test_raw_string_fixture_code_yields_no_include_row(self):
        content = (
            'fn f() {\n'
            '    let bare = r#"fn g() { include_str!(concat!("a", ".rs")) }"#;\n'
            '    let lit = r#"include_str!("sub.rs")"#;\n'
            '}\n'
        )
        rows = [
            row for row in rsc._scan_rust_file(content) if row[1] == "include_str_rs"
        ]
        self.assertEqual(rows, [])


class PythonTargetGateTests(unittest.TestCase):
    def test_beside_verb_literals_need_source_shape(self):
        # mod.rs/artifact_contracts shapes: bare fixture names, expect
        # messages and format templates beside read verbs are not
        # readers (syn rejects them too).
        content = (
            'x = dir.join("plain.rs")\n'
            'y = read("sp ace.rs")\n'
            'z = open(p); expect("read mod.rs")\n'
            'w = dir.join(format("src/fx/{name}.rs"))\n'
            'v = read("src/keep.rs")\n'
        )
        rows = rsc._scan_python_file(content)
        self.assertEqual(rows, [(5, "rs_literal", "src/keep.rs")])

    def test_python_include_mentions_need_source_shape(self):
        content = (
            "line = 'x include_str!(\"a.rs\") y'\n"
            "line2 = 'x include_str!(\"src/b.rs\") y'\n"
        )
        rows = [
            row for row in rsc._scan_python_file(content) if row[1] == "include_str_rs"
        ]
        self.assertEqual(rows, [(2, "include_str_rs", "src/b.rs")])


class MatchUnitTests(unittest.TestCase):
    def test_extract_calls_finds_multiline_and_indirect(self):
        content = (
            'let a = split_sources::read("src/a.rs");\n'
            'let b = split_sources::read(\n'
            '    "src/b.rs",\n'
            ");\n"
            'let c = split_sources::read(path).to_owned();\n'
        )
        calls, _legacy, _refusals = rsc._extract_calls("tests/o.rs", content)
        self.assertEqual(
            [(ln, fam, kind, val) for ln, fam, kind, val, _ in calls],
            [
                (1, "read", "literal", "src/a.rs"),
                (2, "read", "literal", "src/b.rs"),
                (5, "read", "other", "path).to_owned();"),
            ],
        )

    def test_rust_fn_named_read_is_not_a_call(self):
        content = (
            "// a definition is not a call\n"
            "fn read(path: &str) -> String {\n"
            '    fs::read_to_string(path).unwrap()\n'
            "}\n"
        )
        calls, legacy, refusals = rsc._extract_calls(
            "tests/o.rs", content, {"src/a.rs"}
        )
        self.assertEqual(
            [ln for ln, _fam, _kind, _val, _ in calls], []
        )
        self.assertEqual([ln for ln, _form, _raw in legacy], [])
        self.assertEqual(
            [(ln, kind) for ln, kind, _ in refusals],
            [(3, "variable-read")],
        )

    def test_blank_strings_preserves_newlines(self):
        content = 'let a = "x\\\n    y";\nlet b = 1;\n'
        blanked = rsc._blank_strings(content)
        self.assertEqual(blanked.count("\n"), content.count("\n"))
        self.assertEqual(len(blanked), len(content))

    def test_helper_verb_set_matches_call_pattern(self):
        alts = rsc._HELPER_CALL_RE.pattern.split("(?:split_sources::|splitsources\\.)")[1]
        alts = alts.split("\\s*\\(")[0].strip("()").split("|")
        self.assertEqual(set(alts), set(rsc._HELPER_VERBS))

    def test_normalize_target_resolves_relative(self):
        self.assertEqual(
            rsc._normalize_target("tests/x.rs", "../src/scan.rs"),
            "src/scan.rs",
        )
        self.assertEqual(
            rsc._normalize_target("tests/x.rs", "src/a.rs"), "src/a.rs"
        )
        self.assertEqual(
            rsc._normalize_target("a/b/c.py", "../../src/d.rs"), "src/d.rs"
        )

    def test_normalize_target_include_form_resolves_same_dir(self):
        self.assertEqual(
            rsc._normalize_target(
                "src/discovery/engine_counter_tests.rs",
                "engine.rs",
                "include_str_rs",
            ),
            "src/discovery/engine.rs",
        )
        self.assertEqual(
            rsc._normalize_target("tests/x.rs", "../src/scan.rs", "include_str_rs"),
            "src/scan.rs",
        )
        self.assertEqual(
            rsc._normalize_target("src/a.rs", "sub/b.rs", "include_str_rs"),
            "src/sub/b.rs",
        )
        # Read-verb literals stay repo-relative.
        self.assertEqual(
            rsc._normalize_target("tests/x.rs", "engine.rs", "rs_literal"),
            "engine.rs",
        )

    def test_generic_end_and_bare_name_word_boundary(self):
        self.assertTrue(rsc._GENERIC_END_RE.match("\\nfn "))
        self.assertTrue(rsc._GENERIC_END_RE.match("\\nstruct "))
        self.assertFalse(rsc._GENERIC_END_RE.match("fn foo("))
        self.assertFalse(rsc._GENERIC_END_RE.match("x\\nfn "))
        self.assertFalse(rsc._GENERIC_END_RE.match("\\nnope "))
        self.assertEqual(rsc._bare_item_name("Foo::method"), "method")
        self.assertEqual(rsc._bare_item_name("fn Name"), "Name")
        self.assertEqual(rsc._bare_item_name("impl Type"), "Type")
        self.assertEqual(rsc._bare_item_name("Name"), "Name")
        # Word boundary: "foo" must not match inside "foo_bar".
        self.assertIsNone(re.search(r"\bfoo\b", "fn foo_bar("))
        self.assertIsNotNone(re.search(r"\bfoo\b", "fn foo("))

    def test_row_def_var_classifies_bindings(self):
        cache = {
            "t.py": ['RENDER_RS = ROOT / "src" / "r.rs"', "x = 1"],
            "u.rs": ['const FOO: &str = "src/f.rs";', "let y = foo();"],
        }
        self.assertEqual(rsc._row_def_var("X", "t.py", 1, cache), "RENDER_RS")
        self.assertIsNone(rsc._row_def_var("X", "t.py", 2, cache))
        self.assertEqual(rsc._row_def_var("X", "u.rs", 1, cache), "FOO")
        self.assertIsNone(rsc._row_def_var("X", "u.rs", 2, cache))
        self.assertIsNone(rsc._row_def_var("X", "t.py", 99, cache))
        self.assertIsNone(rsc._row_def_var("X", "missing.py", 1, cache))

    def test_item_second_arg_reads_past_first_arg(self):
        content = 'item_body("src/d.rs", "capability_tier")\n'
        start = content.index("item_body(") + len("item_body(")
        self.assertEqual(rsc._item_second_arg(content, start), "capability_tier")
        multiline = 'item_body(\n    "src/d.rs",\n    "Foo::bar",\n)\n'
        start = multiline.index("item_body(") + len("item_body(")
        self.assertEqual(rsc._item_second_arg(multiline, start), "Foo::bar")
        unclosed = 'item_body("src/d.rs"\n'
        start = unclosed.index("item_body(") + len("item_body(")
        self.assertIsNone(rsc._item_second_arg(unclosed, start))


class SwapSetEndToEndTests(unittest.TestCase):
    """Real `cmd_check` runs over scratch git repos (real git, real
    inventory load). Each case builds a base commit, a head commit and
    a worktree inventory, points `rsc.ROOT` at the scratch repo, and
    asserts the exit code plus the violation class."""

    def _git(self, root, *args):
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def _commit_all(self, root, message):
        self._git(root, "add", "-A")
        self._git(
            root,
            "-c",
            "user.email=t@t.t",
            "-c",
            "user.name=t",
            "commit",
            "-qm",
            message,
        )

    def _make_repo(self, base_files, head_files, tsv_rows, split_targets=None,
                     allowlist_rows=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self._git(root, "init", "-q")
        for rel, text in base_files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        tsv = root / "scripts" / "dev" / "reader-inventory.tsv"
        tsv.parent.mkdir(parents=True, exist_ok=True)
        tsv.write_text(
            "# file\tline\tform\ttarget\tdecision\treason\n" + "".join(
                "\t".join(row) + "\n" for row in tsv_rows
            ),
            encoding="utf-8",
        )
        if split_targets is not None:
            targets = root / "scripts" / "dev" / "split-targets.txt"
            targets.write_text(
                "# will-split files\n" + "".join(t + "\n" for t in split_targets),
                encoding="utf-8",
            )
        if allowlist_rows is not None:
            allow = root / "scripts" / "dev" / "reader-swap-allowlist.tsv"
            allow.write_text(
                "# file\tline\treason\n" + "".join(
                    "\t".join(row) + "\n" for row in allowlist_rows
                ),
                encoding="utf-8",
            )
        self._commit_all(root, "base")
        if head_files is not None:
            for rel, text in head_files.items():
                target = root / rel
                if text is None:
                    target.unlink()
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(text, encoding="utf-8")
            self._commit_all(root, "head")
        return root

    def _check(self, root, base="HEAD~1", head="HEAD"):
        old = rsc.ROOT
        rsc.ROOT = root
        try:
            buf = io.StringIO()
            args = argparse.Namespace(base=base, head=head)
            with contextlib.redirect_stdout(buf):
                code = rsc.cmd_check(args)
            return code, buf.getvalue()
        finally:
            rsc.ROOT = old

    def _pending(self, root, pending, base="HEAD~1", head="HEAD"):
        old = rsc.ROOT
        rsc.ROOT = root
        try:
            out, err = io.StringIO(), io.StringIO()
            args = argparse.Namespace(pending=pending, base=base, head=head)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = rsc.cmd_pending(args)
            return code, out.getvalue(), err.getvalue()
        finally:
            rsc.ROOT = old

    def test_green_composite_tree(self):
        base_py = (
            "import sys\n"
            "from pathlib import Path\n"
            'ROOT = Path(".")\n'
            'A_RS = ROOT / "src" / "a.rs"\n'
            "def helper(path):\n"
            "    return Path(path).read_text()\n"
            "def use_a():\n"
            "    return helper(A_RS)\n"
            "def use_b():\n"
            '    text = (ROOT / "src" / "b.rs").read_text()\n'
            "    return text\n"
        )
        head_py = (
            "import sys\n"
            "import splitsources\n"
            "from pathlib import Path\n"
            'ROOT = Path(".")\n'
            'A_RS = ROOT / "src" / "a.rs"\n'
            "def use_a():\n"
            '    return splitsources.read("src/a.rs")\n'
            "def use_b():\n"
            '    text = splitsources.read("src/b.rs")\n'
            "    return text\n"
        )
        base_rs = (
            "fn read(path: &str) -> String { std::fs::read_to_string(path).unwrap() }\n"
            "fn main() {\n"
            '    let a = read("src/a.rs");\n'
            '    let source = read("src/eng.rs");\n'
            '    let production = source.split_once("pub(crate) mod tests").unwrap().0;\n'
            '    let doc = read("src/doc.rs");\n'
            '    let item = doc.split_once("fn thing(").unwrap().1;\n'
            '    let item = item.split_once("\\nfn ").map_or(item, |(b, _)| b);\n'
            "}\n"
        )
        head_rs = (
            '#[path = "../src/test_support/split_sources.rs"]\n'
            "mod split_sources;\n"
            "fn main() {\n"
            '    let a = split_sources::read("src/a.rs");\n'
            '    let production = split_sources::production("src/eng.rs");\n'
            '    let item = split_sources::item_body("src/doc.rs", "thing");\n'
            "}\n"
        )
        rows = [
            ["tests/t.py", "4", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/t.py", "10", "rs_literal", "src/b.rs", "swap", "r"],
            ["tests/u.rs", "3", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/u.rs", "4", "rs_literal", "src/eng.rs", "swap", "r"],
            ["tests/u.rs", "5", "mod_tests_cut", "", "swap", "r"],
            ["tests/u.rs", "7", "item_cut", "fn thing(", "swap", "r"],
            ["tests/u.rs", "8", "item_cut", "\\nfn ", "swap", "r"],
        ]
        root = self._make_repo(
            {"tests/t.py": base_py, "tests/u.rs": base_rs},
            {"tests/t.py": head_py, "tests/u.rs": head_rs},
            rows,
        )
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_omitted_swap_is_red(self):
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n# trailing\n'
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo(
            {"tests/o.py": base},
            {"tests/o.py": base + "# unrelated comment\n"},
            rows,
        )
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped legacy read", out)

    def test_identical_tree_is_red(self):
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.py": base}, None, rows)
        code, out = self._check(root, base="HEAD", head="HEAD")
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped legacy read", out)

    def test_direct_stay_literal_is_red(self):
        base = 'let a = read("src/stay.rs");\n'
        head = 'let a = split_sources::read("src/stay.rs");\n'
        rows = [["tests/s.rs", "1", "rs_literal", "src/stay.rs", "stay", "r"]]
        root = self._make_repo({"tests/s.rs": base}, {"tests/s.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("matches no swap row", out)

    def test_nonsrc_indirect_stay_is_red(self):
        base = (
            "fn read(path: &str) -> String { std::fs::read_to_string(path).unwrap() }\n"
            'fn a() { let x = read("src/ok.rs"); }\n'
            'fn b() { let y = read("crates/ebpf/src/main.rs"); }\n'
        )
        head = (
            "fn read(path: &str) -> String { split_sources::read(path).to_owned() }\n"
            'fn a() { let x = read("src/ok.rs"); }\n'
            'fn b() { let y = read("crates/ebpf/src/main.rs"); }\n'
        )
        rows = [
            ["tests/h.rs", "2", "rs_literal", "src/ok.rs", "swap", "r"],
            ["tests/h.rs", "3", "rs_literal", "crates/ebpf/src/main.rs", "stay", "r"],
        ]
        root = self._make_repo({"tests/h.rs": base}, {"tests/h.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (indirect-helper)", out)

    def test_unresolvable_indirect_is_red(self):
        base = (
            "def helper(path):\n"
            "    return Path(path).read_text()\n"
            "def use_it(something):\n"
            "    return helper(something)\n"
        )
        head = (
            "def helper(path):\n"
            "    return splitsources.read(str(path))\n"
            "def use_it(something):\n"
            "    return helper(something)\n"
        )
        root = self._make_repo({"tests/u.py": base}, {"tests/u.py": head}, [])
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (indirect-helper)", out)

    def test_wrong_family_is_red(self):
        base = 'let a = read("src/a.rs");\n'
        head = 'let a = split_sources::production("src/a.rs");\n'
        rows = [["tests/w.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/w.rs": base}, {"tests/w.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("without a paired mod/read swap row", out)

    def test_extra_literal_missing_row_is_red(self):
        base = "v = 1\n"
        head = 'v = 1\ny = splitsources.read("src/ghost.rs")\n'
        root = self._make_repo({"tests/x.py": base}, {"tests/x.py": head}, [])
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("matches no swap row", out)

    def test_base_with_helper_calls_is_red(self):
        base = 'y = splitsources.read("src/a.rs")\n'
        rows = [["tests/y.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/y.py": base}, None, rows)
        code, out = self._check(root, base="HEAD", head="HEAD")
        self.assertNotEqual(code, 0)
        self.assertIn("already contains helper calls", out)

    def test_indirect_without_callers_is_red(self):
        base = (
            "def helper(path):\n"
            "    return Path(path).read_text()\n"
        )
        head = (
            "def helper(path):\n"
            "    return splitsources.read(str(path))\n"
        )
        root = self._make_repo({"tests/z.py": base}, {"tests/z.py": head}, [])
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (indirect-helper)", out)

    def test_rowless_read_of_split_target_is_green(self):
        base = "v = 1\n"
        head = 'v = 1\ny = splitsources.read("src/split.rs")\n'
        root = self._make_repo(
            {"tests/g.py": base}, {"tests/g.py": head}, [],
            split_targets=["src/split.rs"],
        )
        code, out = self._check(root)
        self.assertEqual(code, 0, out)
        self.assertIn("row-less read(s) of split targets: src/split.rs", out)

    def test_rowless_read_with_same_file_stay_is_red(self):
        base = 'x = (ROOT / "src" / "s.rs").read_text()\n'
        head = 'x = splitsources.read("src/s.rs")\n'
        rows = [["tests/s.py", "1", "rs_literal", "src/s.rs", "stay", "r"]]
        root = self._make_repo(
            {"tests/s.py": base}, {"tests/s.py": head}, rows,
            split_targets=["src/s.rs"],
        )
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("matches no swap row", out)

    def test_rowless_production_without_mod_rows_is_green(self):
        base = "v = 1\n"
        head = 'v = 1\ny = splitsources.production("src/split.rs")\n'
        root = self._make_repo(
            {"tests/p.py": base}, {"tests/p.py": head}, [],
            split_targets=["src/split.rs"],
        )
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_rowless_item_body_without_item_rows_is_green(self):
        base = "v = 1\n"
        head = 'v = 1\ny = splitsources.item_body("src/split.rs", "thing")\n'
        root = self._make_repo(
            {"tests/i.py": base}, {"tests/i.py": head}, [],
            split_targets=["src/split.rs"],
        )
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_indirect_helper_refuses_even_for_split_target(self):
        # Round-4: indirect helpers refuse instead of resolving
        # through callers, even when the target would be in scope.
        base = (
            "def helper(path):\n"
            "    return Path(path).read_text()\n"
            "def use():\n"
            '    return helper("src/split.rs")\n'
        )
        head = (
            "def helper(path):\n"
            "    return splitsources.read(str(path))\n"
            "def use():\n"
            '    return helper("src/split.rs")\n'
        )
        root = self._make_repo(
            {"tests/h.py": base}, {"tests/h.py": head}, [],
            split_targets=["src/split.rs"],
        )
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (indirect-helper)", out)

    def test_pending_rows_are_invisible_to_check(self):
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n# trailing\n'
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "pending", "r"]]
        root = self._make_repo(
            {"tests/o.py": base},
            {"tests/o.py": base + "# unrelated comment\n"},
            rows,
        )
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_pending_open_row_is_listed(self):
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n# trailing\n'
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "pending", "r"]]
        root = self._make_repo(
            {"tests/o.py": base},
            {"tests/o.py": base + "# unrelated comment\n"},
            rows,
        )
        code, out, _err = self._pending(root, "src/a.rs")
        self.assertNotEqual(code, 0)
        self.assertIn("tests/o.py:1", out)
        self.assertIn("open rs_literal", out)

    def test_pending_satisfied_is_silent(self):
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        head = 'x = splitsources.read("src/a.rs")\n'
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "pending", "r"]]
        root = self._make_repo({"tests/o.py": base}, {"tests/o.py": head}, rows)
        code, out, err = self._pending(root, "src/a.rs")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(out, "")

    def test_pending_finds_call_in_header_child(self):
        base = 'let a = read("src/a.rs");\n'
        head_parent = "// reader moved to the child\n"
        head_child = (
            "//! split-from: tests/r.rs\n"
            'let a = split_sources::read("src/a.rs");\n'
        )
        rows = [["tests/r.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo(
            {"tests/r.rs": base},
            {"tests/r.rs": head_parent, "tests/r/part.rs": head_child},
            rows,
        )
        code, out, err = self._pending(root, "src/a.rs")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(out, "")

    def test_pending_missing_file_is_open(self):
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "pending", "r"]]
        root = self._make_repo({"tests/o.py": base}, {"tests/o.py": None}, rows)
        code, out, _err = self._pending(root, "src/a.rs")
        self.assertNotEqual(code, 0)
        self.assertIn("file missing at head", out)

    def test_pending_def_row_satisfied_by_linked_use(self):
        base = (
            'A_RS = ROOT / "src" / "a.rs"\n'
            "def helper(path):\n"
            "    return Path(path).read_text()\n"
            "def use_a():\n"
            "    return helper(A_RS)\n"
        )
        head = (
            'A_RS = ROOT / "src" / "a.rs"\n'
            "def helper(path):\n"
            "    return splitsources.read(str(Path(path).relative_to(ROOT)))\n"
            "def use_a():\n"
            "    return helper(A_RS)\n"
        )
        rows = [["tests/t.py", "1", "rs_literal", "src/a.rs", "pending", "r"]]
        root = self._make_repo({"tests/t.py": base}, {"tests/t.py": head}, rows)
        code, out, err = self._pending(root, "src/a.rs")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(out, "")

    def test_pending_production_call_satisfies_paired_rows(self):
        base = (
            "fn read(path: &str) -> String { String::new() }\n"
            "fn main() {\n"
            '    let source = read("src/eng.rs");\n'
            '    let production = source.split_once("pub(crate) mod tests").unwrap().0;\n'
            "}\n"
        )
        head = (
            "fn read(path: &str) -> String { String::new() }\n"
            "fn main() {\n"
            '    let production = split_sources::production("src/eng.rs");\n'
            "}\n"
        )
        rows = [
            ["tests/u.rs", "3", "rs_literal", "src/eng.rs", "swap", "r"],
            ["tests/u.rs", "4", "mod_tests_cut", "", "swap", "r"],
        ]
        root = self._make_repo({"tests/u.rs": base}, {"tests/u.rs": head}, rows)
        code, out, err = self._pending(root, "src/eng.rs")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(out, "")

    def test_pending_no_rows_for_root(self):
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "pending", "r"]]
        root = self._make_repo({"tests/o.py": base}, None, rows)
        code, out, err = self._pending(root, "src/ghost.rs", base="HEAD", head="HEAD")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(out, "")
        self.assertIn("no swap or pending rows", err)

    def test_shell_unswapped_is_red(self):
        base = (
            "#!/bin/sh\n"
            "grep -q 'alpha' src/a.rs || exit 1\n"
            "grep -q 'beta' src/a.rs || exit 1\n"
        )
        rows = [
            ["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"],
            ["scripts/job.sh", "3", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo(
            {"scripts/job.sh": base},
            {"scripts/job.sh": base + "# unrelated comment\n"},
            rows,
        )
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped legacy read", out)

    def test_shell_wrapper_swap_is_green(self):
        base = (
            "#!/bin/sh\n"
            "grep -q 'alpha' src/a.rs || exit 1\n"
            "grep -q 'beta' src/a.rs || exit 1\n"
        )
        head = (
            "#!/bin/sh\n"
            "_src() {\n"
            "    python3 -c 'import sys; sys.path.insert(0, \"scripts/lib\"); "
            "import splitsources; "
            "sys.stdout.write(splitsources.read(\"src/a.rs\"))'\n"
            "}\n"
            "_src | grep -q 'alpha' || exit 1\n"
            "_src | grep -q 'beta' || exit 1\n"
        )
        rows = [
            ["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"],
            ["scripts/job.sh", "3", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_shell_dead_wrapper_pairs_textually(self):
        # A binding with no invocations is dead code, and dead code
        # pairs textually (the same rule as an uncalled Rust/Python
        # helper): the row is satisfied, liveness is out of scope.
        base = (
            "#!/bin/sh\n"
            "grep -q 'alpha' src/a.rs || exit 1\n"
        )
        head = (
            "#!/bin/sh\n"
            "_src() {\n"
            "    python3 -c 'import splitsources; "
            "print(splitsources.read(\"src/a.rs\"))'\n"
            "}\n"
            "echo done\n"
        )
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_workflow_run_unswapped_is_red(self):
        base = (
            "name: x\n"
            "on: push\n"
            "jobs:\n"
            "  a:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: grep -q 'alpha' src/a.rs\n"
        )
        rows = [
            [".github/workflows/x.yml", "7", "rs_literal", "src/a.rs", "swap", "r"]
        ]
        root = self._make_repo(
            {".github/workflows/x.yml": base},
            {".github/workflows/x.yml": base + "# unrelated\n"},
            rows,
        )
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped legacy read", out)

    def test_workflow_run_swap_is_green(self):
        base = (
            "name: x\n"
            "on: push\n"
            "jobs:\n"
            "  a:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: grep -q 'alpha' src/a.rs\n"
        )
        head = (
            "name: x\n"
            "on: push\n"
            "jobs:\n"
            "  a:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: python3 -c 'import splitsources; "
            "print(splitsources.read(\"src/a.rs\"))' | grep -q 'alpha'\n"
        )
        rows = [
            [".github/workflows/x.yml", "7", "rs_literal", "src/a.rs", "swap", "r"]
        ]
        root = self._make_repo(
            {".github/workflows/x.yml": base}, {".github/workflows/x.yml": head}, rows
        )
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_pending_shell_wrapper_use_satisfies(self):
        base = (
            "#!/bin/sh\n"
            "grep -q 'alpha' src/a.rs || exit 1\n"
            "grep -q 'beta' src/a.rs || exit 1\n"
        )
        head = (
            "#!/bin/sh\n"
            "_src() {\n"
            "    python3 -c 'import splitsources; "
            "print(splitsources.read(\"src/a.rs\"))'\n"
            "}\n"
            "_src | grep -q 'alpha' || exit 1\n"
            "_src | grep -q 'beta' || exit 1\n"
        )
        rows = [
            ["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"],
            ["scripts/job.sh", "3", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out, err = self._pending(root, "src/a.rs")
        self.assertEqual(code, 0, out + err)
        self.assertEqual(out, "")

    def test_pending_base_defaults_to_tsv_header(self):
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        head = 'x = splitsources.read("src/a.rs")\n'
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "pending", "r"]]
        root = self._make_repo({"tests/o.py": base}, {"tests/o.py": head}, rows)
        sha = self._git(root, "rev-parse", "HEAD~1").strip()
        tsv = root / "scripts" / "dev" / "reader-inventory.tsv"
        text = tsv.read_text(encoding="utf-8")
        tsv.write_text(
            text.replace(
                "# file\tline\tform\ttarget\tdecision\treason\n",
                f"# file\tline\tform\ttarget\tdecision\treason (base {sha}; test)\n",
                1,
            ),
            encoding="utf-8",
        )
        code, out, err = self._pending(root, "src/a.rs", base=None)
        self.assertEqual(code, 0, out + err)
        self.assertEqual(out, "")

    def test_ordered_read_satisfies_its_row(self):
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let x = split_sources::read_ordered("src/a.rs"); }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_ordered_production_satisfies_its_pair(self):
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let cut = x.split_once("#[cfg(test)]\\nmod tests"); }\n'
        )
        head = 'fn a() { let x = split_sources::production_ordered("src/a.rs"); }\n'
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "mod_tests_cut", "", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_chunks_read_satisfies_its_row(self):
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let x = split_sources::read_chunks("src/a.rs"); }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_chunks_production_claims_its_read_row_without_mods(self):
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let x = split_sources::production_chunks("src/a.rs"); }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_ordered_removed_is_red(self):
        # Killing fixture: the ordered call is gone while its swap row
        # stands, so the reader is unswapped again.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let x = 1; }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_at_calls_are_invisible(self):
        # Explicit-root fixture calls are ignored: green comes from
        # the ordered call, and the fixture call neither claims nor
        # violates.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            'fn a() { let x = split_sources::read_ordered("src/a.rs"); }\n'
            'fn t() { let c = split_sources::read_chunks_at(dir, "src/fx.rs"); }\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_at_call_alone_satisfies_nothing(self):
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn t() { let c = split_sources::read_chunks_at(dir, "src/a.rs"); }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_structural_item_inner_covers_its_row(self):
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let x = split_sources::item_inner("src/a.rs", "fn target"); }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_structural_items_cover_their_rows(self):
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            'fn a() { let x = split_sources::items_in("src/a.rs"); }\n'
            'fn b() { let y = split_sources::item_index("src/a.rs", "fn target"); }\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_structural_production_items_cover_their_rows(self):
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let x = split_sources::production_items_in("src/a.rs"); }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_structural_out_of_scope_is_red(self):
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            'fn a() { let x = split_sources::read_ordered("src/a.rs"); }\n'
            'fn b() { let y = split_sources::item_inner("src/elsewhere.rs", "fn t"); }\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("matches no swap row", out)

    def test_devin_three_leftover_reads_report_three_violations(self):
        # Round-3 killing fixture: Devin's mutant (one structural call
        # beside three leftover legacy reads over four rows) must report
        # exactly three violations, one per leftover read.
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let x = read("src/a.rs"); }\n'
            'fn c() { let x = read("src/a.rs"); }\n'
            'fn d() { let x = read("src/a.rs"); }\n'
        )
        head = (
            'fn r() { let b = split_sources::item_inner("src/a.rs", "fn one"); }\n'
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let x = read("src/a.rs"); }\n'
            'fn c() { let x = read("src/a.rs"); }\n'
        )
        rows = [
            ["tests/o.rs", str(n), "rs_literal", "src/a.rs", "swap", "r"]
            for n in (1, 2, 3, 4)
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("3 swap-set violation(s)", out)
        self.assertEqual(out.count("unswapped legacy read"), 3)

    def test_single_item_structural_covers_only_one_row(self):
        # Devin fixture (a): several rows plus a single single-item
        # structural call and no legacy read must stay red.
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let x = read("src/a.rs"); }\n'
            'fn c() { let x = read("src/a.rs"); }\n'
            'fn d() { let x = read("src/a.rs"); }\n'
        )
        head = 'fn r() { let b = split_sources::item_inner("src/a.rs", "fn one"); }\n'
        rows = [
            ["tests/o.rs", str(n), "rs_literal", "src/a.rs", "swap", "r"]
            for n in (1, 2, 3, 4)
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_structural_plus_leftover_read_is_red(self):
        # Devin fixture (b): one satisfied row plus one leftover legacy
        # read must report exactly that read.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            'fn r() { let b = split_sources::item_inner("src/a.rs", "fn one"); }\n'
            'fn a() { let x = read("src/a.rs"); }\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("1 swap-set violation(s)", out)
        self.assertEqual(out.count("unswapped legacy read"), 1)

    def test_structural_plus_leftover_include_is_red(self):
        # Devin fixture (b) for include_str!: the leftover include beside
        # a structural replacement must be reported exactly once.
        base = 'fn a() { let x = include_str!("o.rs"); }\n'
        head = (
            'fn r() { let b = split_sources::item_inner("tests/o.rs", "fn one"); }\n'
            'fn a() { let x = include_str!("o.rs"); }\n'
        )
        rows = [["tests/o.rs", "1", "include_str_rs", "o.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("1 swap-set violation(s)", out)
        self.assertEqual(out.count("unswapped legacy read"), 1)

    def test_two_structural_cover_two_rows(self):
        # Per-call-site counting: two structural calls satisfy two rows.
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let x = read("src/a.rs"); }\n'
        )
        head = (
            'fn r() { let b = split_sources::item_inner("src/a.rs", "fn one"); }\n'
            'fn s() { let b = split_sources::item_sig("src/a.rs", "fn two"); }\n'
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)
        self.assertIn("structural coverage", out)

    def test_path_construction_plus_helper_is_green(self):
        # A leftover path construction whose read moved to a helper is
        # not a legacy read: only direct read verbs count.
        base = 'p = ROOT / "src/a.rs"\nt = p.read_text()\n'
        head = 'p = ROOT / "src/a.rs"\nt = splitsources.read("src/a.rs")\n'
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_fixture_write_plus_helper_is_green(self):
        # A fixture write of a same-named scratch path is not a read.
        base = 'p = ROOT / "src/a.rs"\nt = p.read_text()\n'
        head = (
            "def _write_fixture(root):\n"
            '    (root / "src" / "a.rs").write_text("mod x;\\n")\n'
            't = splitsources.read("src/a.rs")\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_structural_production_covers_only_one_row(self):
        # Per-call-site counting for production verbs: one structural
        # production call beside two rows must stay red.
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let x = read("src/a.rs"); }\n'
        )
        head = 'fn r() { let b = split_sources::production_items_in("src/a.rs"); }\n'
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_pending_legacy_reads_are_tolerated(self):
        # Pending rows are future swaps: their raw readers stay until
        # regen promotes them, so the head scan tolerates the pending
        # count per target instead of flagging it.
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let y = read("src/a.rs"); }\n'
        )
        head = (
            'fn a() { let x = split_sources::read_ordered("src/a.rs"); }\n'
            'fn b() { let y = read("src/a.rs"); }\n'
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "pending", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_pending_allowance_is_exact(self):
        # The pending tolerance covers exactly the pending count: one
        # raw read beyond it is still one violation.
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let y = read("src/a.rs"); }\n'
        )
        head = (
            'fn a() { let x = split_sources::read_ordered("src/a.rs"); }\n'
            'fn b() { let y = read("src/a.rs"); }\n'
            'fn c() { let z = read("src/a.rs"); }\n'
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "pending", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("1 swap-set violation(s)", out)
        self.assertEqual(out.count("unswapped legacy read"), 1)

    def test_swap_stay_collision_fails_loud(self):
        # A target with both swap and stay rows in one file would let a
        # stay exemption mask a swap row: fail loudly instead.
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let y = read("src/a.rs"); }\n'
        )
        head = (
            'fn a() { let x = split_sources::read_ordered("src/a.rs"); }\n'
            'fn b() { let y = read("src/a.rs"); }\n'
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "stay", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("both swap and stay", out)

    def test_rust_commented_helper_refuses(self):
        # Round-4 F2: helper-shaped text in a comment never satisfies
        # a row; it refuses with a typed reason.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() {}\n// split_sources::read("src/a.rs")\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_rust_raw_string_helper_refuses(self):
        # Round-4 F2: helper-shaped text in a raw string never
        # satisfies a row; it refuses unless allowlisted.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            'fn a() {\n'
            '    let sample = r#"fn f() { split_sources::read("src/a.rs"); }"#;\n'
            '}\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_rust_quoted_string_helper_refuses(self):
        # Round-4 F2: helper-shaped text in a regular string literal
        # refuses like any other string span.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let s = "see split_sources::read(\\"src/a.rs\\")"; }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_python_comment_helper_refuses(self):
        # Round-4 F2: helper-shaped text in a Python comment refuses.
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        head = 'x = 1\n# splitsources.read("src/a.rs")\n'
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_python_triple_quoted_helper_refuses(self):
        # Round-4 F2: helper-shaped text in a triple-quoted string
        # refuses.
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        head = 'x = 1\ndoc = """use splitsources.read("src/a.rs")"""\n'
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_shell_comment_helper_refuses(self):
        # Round-4 F2: helper-shaped text in a shell comment refuses
        # instead of pairing.
        base = '#!/bin/sh\ngrep -q alpha src/a.rs\n'
        head = '#!/bin/sh\n# splitsources.read("src/a.rs")\n'
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_embedded_driver_without_allowlist_refuses(self):
        # Round-4 F2: an embedded driver string is not proven
        # executable by classification alone; without an allowlist row
        # its helper-shaped text refuses.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            'fn a() {\n'
            '    let driver = r#"def f():\n'
            '    return splitsources.read("src/a.rs")\n'
            '"#;\n'
            '}\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_embedded_driver_with_allowlist_is_green(self):
        # Round-4 F2 positive control: an allowlisted embedded driver
        # (human-proven executable) suppresses the refusal, and the
        # row pairs with the top-level helper.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            'fn a() { let x = split_sources::read("src/a.rs"); }\n'
            'fn b() {\n'
            '    let driver = r#"def f():\n'
            '    return splitsources.read("src/a.rs")\n'
            '"#;\n'
            '}\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        allow = [[
            "tests/o.rs", "4",
            "comment-helper: embedded python driver, verified executed",
        ]]
        root = self._make_repo(
            {"tests/o.rs": base}, {"tests/o.rs": head}, rows,
            allowlist_rows=allow,
        )
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_python_syntax_error_refuses(self):
        # Round-4: an unparseable Python file cannot be proven; the
        # checker refuses instead of guessing or crashing.
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        head = 'x = (ROOT / "src" / "a.rs").read_text(\n'
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (syntax-error)", out)

    def test_stale_allowlist_row_fails(self):
        # Round-4: an allowlist row with no matching refusal is stale
        # and fails the check.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let x = split_sources::read("src/a.rs"); }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        allow = [["tests/o.rs", "9", "comment-helper: stale row"]]
        root = self._make_repo(
            {"tests/o.rs": base}, {"tests/o.rs": head}, rows,
            allowlist_rows=allow,
        )
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("stale allowlist", out)

    def test_variable_read_with_builder_refuses(self):
        # Round-4 F1a: a variable read beside a swap-target path
        # construction and a helper still refuses (the helper pairs
        # the row; the leftover read cannot be proven).
        base = 'p = ROOT / "src/a.rs"\nt = p.read_text()\n'
        head = (
            'p = ROOT / "src/a.rs"\n'
            't = p.read_text()\n'
            'u = splitsources.read("src/a.rs")\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_multiline_open_literal_is_hit(self):
        # Round-4 F1b: a direct literal split across lines still
        # counts as a leftover legacy read.
        base = 't = open("src/a.rs").read()\n'
        head = (
            't = open(\n'
            '    "src/a.rs"\n'
            ').read()\n'
            'u = splitsources.read("src/a.rs")\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("1 swap-set violation(s)", out)
        self.assertEqual(out.count("unswapped legacy read"), 1)

    def test_multiline_path_wrapped_read_refuses(self):
        # Round-4 F1b twin: a transparent stdlib Path() literal is
        # the literal itself, so it hits as a legacy read.
        base = 't = Path("src/a.rs").read_text()\n'
        head = (
            't = Path(\n'
            '    "src/a.rs"\n'
            ').read_text()\n'
            'u = splitsources.read("src/a.rs")\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped legacy read", out)

    def test_rust_path_new_variable_twin_refuses(self):
        # Round-4 F1c: the Rust builder-plus-variable twin refuses.
        base = 'fn a() { let t = read("src/a.rs"); }\n'
        head = (
            'fn a() {\n'
            '    let p = std::path::Path::new("src/a.rs");\n'
            '    let t = std::fs::read_to_string(&p).unwrap();\n'
            '    let u = split_sources::read("src/a.rs");\n'
            '}\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_enumeration_gated_variable_read_refuses(self):
        # Round-4 F1: a directory walk feeding a variable read
        # refuses even with no swap literal in scope.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            'fn a() { let x = split_sources::read("src/a.rs"); }\n'
            'fn walk(dir: &std::path::Path) {\n'
            '    for entry in std::fs::read_dir(dir).unwrap() {\n'
            '        let t = std::fs::read_to_string(&entry.unwrap().path()).unwrap();\n'
            '    }\n'
            '}\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_variable_read_without_trigger_passes(self):
        # Round-4 F1 precision: a variable read with no swap literal
        # or enumeration in scope stays green.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            'fn a() { let x = split_sources::read("src/a.rs"); }\n'
            'fn docs() {\n'
            '    for path in ["docs/a.md", "docs/b.md"] {\n'
            '        let t = read(path);\n'
            '    }\n'
            '}\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_python_param_read_refuses(self):
        # Round-4: a read of a parameter refuses (callers are
        # unknowable), even with no trigger in scope.
        base = 'def f(p):\n    return p.read_text()\n'
        head = (
            'def f(p):\n'
            '    return p.read_text()\n'
            'u = splitsources.read("src/a.rs")\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_python_param_default_read_refuses(self):
        # Round-4: a literal default does not save a parameter read
        # (callers override it).
        base = 'def f(p):\n    return p.read_text()\n'
        head = (
            'def f(p="docs/x.md"):\n'
            '    return p.read_text()\n'
            'u = splitsources.read("src/a.rs")\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_rust_param_read_refuses(self):
        # Round-4: a read of a Rust parameter refuses.
        base = 'fn a() { let t = read("src/a.rs"); }\n'
        head = (
            'fn f(p: &std::path::Path) { let t = read(p); }\n'
            'fn a() { let x = split_sources::read("src/a.rs"); }\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_rust_closure_param_read_refuses(self):
        # Round-4: a read of a closure parameter refuses.
        base = 'fn a() { let t = read("src/a.rs"); }\n'
        head = (
            'fn a() { let x = split_sources::read("src/a.rs"); }\n'
            'fn f(list: &[&str]) { list.iter().map(|p| read(p)); }\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_bare_assign_read_refuses(self):
        # Round-4: a bare literal assigned then read via variable
        # refuses (the literal triggers, the read is unproven).
        base = 'p = "x"\nt = p.read_text()\n'
        head = (
            'p = "src/a.rs"\n'
            't = p.read_text()\n'
            'u = splitsources.read("src/a.rs")\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_rust_bare_assign_read_refuses(self):
        # Round-4: the Rust bare-assign twin refuses.
        base = 'fn a() { let t = read("src/a.rs"); }\n'
        head = (
            'fn a() {\n'
            '    let p = "src/a.rs";\n'
            '    let t = read(p);\n'
            '    let u = split_sources::read("src/a.rs");\n'
            '}\n'
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_chain_target_classifies_shapes(self):
        import ast as py_ast

        def target_of(expr):
            tree = py_ast.parse(f"x = ({expr}).read_text()")
            call = next(
                n for n in py_ast.walk(tree) if isinstance(n, py_ast.Call)
            )
            return rsc._py_chain_target(call.func.value)

        self.assertEqual(target_of('ROOT / "src" / "a.rs"'), ("lit", "src/a.rs"))
        self.assertEqual(target_of('"src/a.rs"'), ("lit", "src/a.rs"))
        self.assertEqual(target_of('ROOT / "tests" / "x.py"'), ("nonrs", None))
        self.assertEqual(target_of("p"), ("nonlit", None))
        self.assertEqual(target_of('ROOT / var / "a.rs"'), ("nonlit", None))
        self.assertEqual(target_of('ROOT / var / "x.py"'), ("nonrs", None))

    def test_shared_binding_refuses(self):
        # Round-4: one hoisted call feeding two uses refuses (one
        # call site counted once); the allowlist twin below greens it.
        base = 'fn a() { let x = read("src/a.rs"); }\nfn b() { let y = read("src/a.rs"); }\n'
        head = (
            "fn a() {\n"
            '    let capture = split_sources::read_chunks("src/a.rs");\n'
            "    use_it(&capture);\n"
            "    use_it(&capture);\n"
            "}\n"
            "fn use_it(c: &str) {}\n"
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (shared-binding)", out)

    def test_shared_binding_with_allowlist_is_green(self):
        # Round-4: the allowlisted shared binding greens (rows claimed
        # by the refusal, human-verified uses).
        base = 'fn a() { let x = read("src/a.rs"); }\nfn b() { let y = read("src/a.rs"); }\n'
        head = (
            "fn a() {\n"
            '    let capture = split_sources::read_chunks("src/a.rs");\n'
            "    use_it(&capture);\n"
            "    use_it(&capture);\n"
            "}\n"
            "fn use_it(c: &str) {}\n"
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        allow = [[
            "tests/o.rs", "2",
            "shared-binding: one hoisted read, two verified uses",
        ]]
        root = self._make_repo(
            {"tests/o.rs": base}, {"tests/o.rs": head}, rows,
            allowlist_rows=allow,
        )
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_production_chunks_single_call_covers_one_row(self):
        # Round-4 F3: one no-mod production call beside two rows stays
        # red (one call claims at most one row).
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let x = read("src/a.rs"); }\n'
        )
        head = 'fn a() { let x = split_sources::production_chunks("src/a.rs"); }\n'
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_production_ordered_single_call_covers_one_row(self):
        # Round-4 F3 twin for production_ordered.
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let x = read("src/a.rs"); }\n'
        )
        head = 'fn a() { let x = split_sources::production_ordered("src/a.rs"); }\n'
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_two_production_calls_cover_two_rows(self):
        # Round-4 F3 healthy twin: two calls satisfy two rows.
        base = (
            'fn a() { let x = read("src/a.rs"); }\n'
            'fn b() { let x = read("src/a.rs"); }\n'
        )
        head = (
            'fn a() { let x = split_sources::production_ordered("src/a.rs"); }\n'
            'fn b() { let x = split_sources::production_chunks("src/a.rs"); }\n'
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_shell_heredoc_helper_refuses(self):
        # Round-4 F2: helper-shaped text in a heredoc refuses.
        base = '#!/bin/sh\ngrep -q alpha src/a.rs\n'
        head = (
            '#!/bin/sh\n'
            'cat <<EOF\n'
            'see splitsources.read("src/a.rs")\n'
            'EOF\n'
        )
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_python_fstring_call_pairs(self):
        # Round-4 F2 precision: a helper call inside an f-string
        # replacement field is real code and pairs.
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        head = 'x = f"{splitsources.read(\'src/a.rs\')}"\n'
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_python_fstring_text_refuses(self):
        # Round-4 F2 precision: helper-shaped text in an f-string
        # literal part refuses.
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        head = 'x = f"use splitsources.read(\'src/a.rs\')"\n'
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_shared_binding_ignores_later_function_uses(self):
        # Same-named variables in later functions never credit a use:
        # one real use for two rows stays red.
        base = 'fn a() { let x = read("src/a.rs"); }\nfn b() { let y = read("src/a.rs"); }\n'
        head = (
            'fn a() {\n    let capture = split_sources::read_chunks("src/a.rs");\n'
            "    use_it(&capture);\n}\n"
            "fn use_it(c: &str) {}\n"
            "fn b() {\n    let capture = 1;\n    use_it(&capture);\n}\n"
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_shared_binding_short_uses_is_red(self):
        # One call used once cannot cover two rows (deletion, not hoist).
        base = 'fn a() { let x = read("src/a.rs"); }\nfn b() { let y = read("src/a.rs"); }\n'
        head = (
            'fn a() { let capture = split_sources::read_chunks("src/a.rs"); }\n'
            "fn use_it(c: &str) {}\n"
            "fn b() { use_it(&capture); }\n"
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_python_item_verbs_satisfy_rows(self):
        base = 'text = ROOT.joinpath("src/a.rs").read_text()\n'
        head = (
            "items = splitsources.items(\"src/a.rs\")\n"
            "prod = splitsources.production_items(\"src/a.rs\")\n"
        )
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.py": base}, {"tests/o.py": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_pending_shell_wrapper_use_undercount_matches_check(self):
        # Pending/check parity: one wrapper use for two same-target
        # rows is short in both modes (pending must not count the
        # bound call and its use as two satisfactions).
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\ngrep -q 'beta' src/a.rs || exit 1\n"
        head = (
            "#!/bin/sh\n"
            "_src() {\n"
            "    python3 -c 'import sys; sys.path.insert(0, \"scripts/lib\"); "
            "import splitsources; "
            "sys.stdout.write(splitsources.read(\"src/a.rs\"))'\n"
            "}\n"
            "_src | grep -q 'alpha' || exit 1\n"
        )
        rows = [
            ["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"],
            ["scripts/job.sh", "3", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        code, out, err = self._pending(root, "src/a.rs")
        self.assertNotEqual(out, "")

    def test_f1a_variable_two_step_leftover_refuses(self):
        # F1a: `p = ROOT / "src/a.rs"; p.read_text()` beside a
        # helper is an unswapped read through a variable: red.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            's = splitsources.read("src/a.rs")\n'
            'p = ROOT / "src/a.rs"\n'
            "t = p.read_text()\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_f1b_multiline_path_literal_leftover_is_red(self):
        # F1b: a direct Path("src/a.rs") literal split across lines
        # beside a helper is still a legacy read: red.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            's = splitsources.read("src/a.rs")\n'
            "t = Path(\n"
            '    "src/a.rs"\n'
            ").read_text()\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped", out)

    def test_f1b2_multiline_open_literal_is_red(self):
        # F1b twin: open("src/a.rs") split across lines is red.
        base = 't = open("src/a.rs").read()\n'
        head = (
            "import splitsources\n"
            's = splitsources.read("src/a.rs")\n'
            "t = open(\n"
            '    "src/a.rs"\n'
            ").read()\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped", out)

    def test_f1c_rust_path_new_variable_twin_refuses(self):
        # F1c: `Path::new("src/a.rs")` bound and read through a
        # variable beside a helper: red.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            "fn a() {\n"
            '    let s = split_sources::read("src/a.rs");\n'
            '    let p = std::path::Path::new("src/a.rs");\n'
            "    let t = std::fs::read_to_string(&p);\n"
            "}\n"
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_f1c2_rust_multiline_literal_is_red(self):
        # F1c twin: a direct literal split across lines is red.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            "fn a() {\n"
            '    let s = split_sources::read("src/a.rs");\n'
            "    let t = std::fs::read_to_string(\n"
            '        "src/a.rs",\n'
            "    );\n"
            "}\n"
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped", out)

    def test_f2_rust_comment_helper_refuses(self):
        # F2: a helper-shaped line comment never satisfies a row.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() {}\n// split_sources::read("src/a.rs")\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_f2_rust_raw_string_helper_refuses(self):
        # F2: helper-shaped text in a raw string never pairs.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            "fn a() {\n"
            '    let s = r#"split_sources::read("src/a.rs")"#;\n'
            "}\n"
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_f2_python_comment_and_docstring_helper_refuse(self):
        # F2: helper-shaped text in a comment or a triple-quoted
        # string never satisfies a row.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            '"""splitsources.read("src/a.rs")"""\n'
            '# splitsources.read("src/a.rs")\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_f2_shell_comment_helper_refuses(self):
        # F2: a helper-shaped shell comment never pairs.
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\n"
        head = '#!/bin/sh\n# splitsources.read("src/a.rs")\n'
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_f2_embedded_driver_pairs(self):
        # F2 positive control: a python3 -c embedded driver call is
        # proven executable and satisfies its row.
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\n"
        head = (
            "#!/bin/sh\n"
            "_src() {\n"
            "    python3 -c 'import sys; sys.path.insert(0, \"scripts/lib\"); "
            "import splitsources; "
            "sys.stdout.write(splitsources.read(\"src/a.rs\"))'\n"
            "}\n"
            "_src | grep -q 'alpha' || exit 1\n"
        )
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_embedded_comment_body_refuses(self):
        # Round-5 finding 1: a comment inside a python3 -c body is
        # not a call and never satisfies a row.
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\n"
        head = (
            "#!/bin/sh\n"
            "python3 -c '# splitsources.read(\"src/a.rs\")'\n"
        )
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_embedded_string_body_refuses(self):
        # Round-5 finding 1: helper-shaped text in a body string
        # refuses instead of pairing.
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\n"
        head = (
            "#!/bin/sh\n"
            "python3 -c 'x = \"splitsources.read(\\\"src/a.rs\\\")\"'\n"
        )
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (comment-helper)", out)

    def test_embedded_bare_attribute_pairs_nothing(self):
        # Round-5 finding 1: a helper attribute without a call node
        # pairs nothing; the row stays unswapped.
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\n"
        head = (
            "#!/bin/sh\n"
            "python3 -c 'x = splitsources.read'\n"
        )
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_embedded_plain_statement_pairs_nothing(self):
        # Round-5 finding 1: a call-free body pairs nothing.
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\n"
        head = "#!/bin/sh\npython3 -c 'x = 1'\n"
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_embedded_unparseable_body_refuses(self):
        # Round-5 finding 1: a body that does not parse refuses
        # the whole site instead of pairing textually.
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\n"
        head = "#!/bin/sh\npython3 -c 'def broken(:'\n"
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (syntax-error)", out)

    def test_embedded_multiline_body_maps_lines(self):
        # Round-5 finding 1: body findings map to shell lines (the
        # legacy read on body line 2 reports shell line 3).
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\n"
        head = (
            "#!/bin/sh\n"
            "python3 -c 'import splitsources\n"
            "x = open(\"src/a.rs\").read()'\n"
        )
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("job.sh:3: unswapped legacy read", out)

    def test_helper_namespace_boundary_rejects(self):
        # Round-5 finding 3: a wrong namespace concatenated to the
        # helper name is not the helper (legacy read, not a pair).
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let x = xsplit_sources::read("src/a.rs"); }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped legacy read", out)

    def test_helper_namespace_boundary_allows_qualified(self):
        # A path-qualified helper call is still the helper.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = 'fn a() { let x = crate::split_sources::read("src/a.rs"); }\n'
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_shell_comment_wrong_namespace_is_not_helper_shaped(self):
        # Round-5 finding 3 (shell): the misspelled namespace in a
        # comment is not helper-shaped text (no comment refusal;
        # the row still fails as unswapped).
        base = "#!/bin/sh\ngrep -q 'alpha' src/a.rs || exit 1\n"
        head = '#!/bin/sh\n# xsplit_sources::read("src/a.rs")\n'
        rows = [["scripts/job.sh", "2", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/job.sh": base}, {"scripts/job.sh": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertNotIn("refusal (comment-helper)", out)

    def test_nonliteral_include_refuses(self):
        # Round-5 finding 4: a non-literal include beside a helper
        # refuses instead of staying invisible.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            "fn a() {\n"
            '    let x = split_sources::read("src/a.rs");\n'
            '    let y = include_str!(concat!("src/", "a.rs"));\n'
            "}\n"
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)
        self.assertIn("include_str!", out)

    def test_allowlist_split_target_mislabeled_fails(self):
        # Round-5 finding 2: a row claiming stay/non-swap for a
        # path listed in split-targets.txt fails the check.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            's = splitsources.read("src/a.rs")\n'
            'p = ROOT / "src/a.rs"\n'
            "t = p.read_text()\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        allow = [[
            "scripts/o.py", "4",
            "variable-read: reads p via ROOT chain (src/a.rs; stay, non-swap)",
        ]]
        root = self._make_repo(
            {"scripts/o.py": base}, {"scripts/o.py": head}, rows,
            split_targets=["src/a.rs"], allowlist_rows=allow,
        )
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("split target", out)

    def test_allowlist_split_target_abbrev_mislabeled_fails(self):
        # Round-5 finding 2 twin: abbreviated `...` paths match by
        # suffix, so they cannot dodge the self-check either.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            's = splitsources.read("src/a.rs")\n'
            'p = ROOT / "src/a.rs"\n'
            "t = p.read_text()\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        allow = [[
            "scripts/o.py", "4",
            "variable-read: reads p (src/.../a.rs; stay, non-swap)",
        ]]
        root = self._make_repo(
            {"scripts/o.py": base}, {"scripts/o.py": head}, rows,
            split_targets=["src/a.rs"], allowlist_rows=allow,
        )
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("split target", out)

    def test_allowlist_honest_nonswap_row_passes(self):
        # Control: a non-swap claim over a non-split path stays green.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            's = splitsources.read("src/a.rs")\n'
            'p = ROOT / "src/a.rs"\n'
            "t = p.read_text()\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        allow = [[
            "scripts/o.py", "4",
            "variable-read: reads temp fragment (tempdir; non-swap)",
        ]]
        root = self._make_repo(
            {"scripts/o.py": base}, {"scripts/o.py": head}, rows,
            split_targets=["src/a.rs"], allowlist_rows=allow,
        )
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_f3_one_production_call_two_rows_is_red(self):
        # F3: one production call claims at most one row; the
        # second row stays an unswapped reader.
        base = 'fn a() { let x = read("src/a.rs"); }\nfn b() { let y = read("src/a.rs"); }\n'
        head = 'fn a() { let x = split_sources::production_chunks("src/a.rs"); }\n'
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

    def test_f3_two_production_calls_two_rows_is_green(self):
        # F3 healthy twin: two calls satisfy two rows.
        base = 'fn a() { let x = read("src/a.rs"); }\nfn b() { let y = read("src/a.rs"); }\n'
        head = (
            'fn a() { let x = split_sources::production_chunks("src/a.rs"); }\n'
            'fn b() { let y = split_sources::production_chunks("src/a.rs"); }\n'
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_f3_shared_production_binding_refuses(self):
        # F3 sharing twin: one production call used twice covers
        # two rows but still refuses (read-family parity).
        base = 'fn a() { let x = read("src/a.rs"); }\nfn b() { let y = read("src/a.rs"); }\n'
        head = (
            "fn a() {\n"
            '    let capture = split_sources::production_chunks("src/a.rs");\n'
            "    use_it(&capture);\n"
            "    use_it(&capture);\n"
            "}\n"
            "fn use_it(c: &str) {}\n"
        )
        rows = [
            ["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"],
            ["tests/o.rs", "2", "rs_literal", "src/a.rs", "swap", "r"],
        ]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (shared-binding)", out)
        self.assertNotIn("unswapped reader", out)

    def test_indirect_helper_call_refuses(self):
        # A helper verb with a non-literal target is not provably
        # the swap target: it refuses instead of pairing.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            "def load(target):\n"
            "    return splitsources.read(target)\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (indirect-helper)", out)

    def test_shadowed_path_constructor_refuses(self):
        # A file-local `Path` is not proven stdlib, so its call
        # stays opaque and refuses instead of unwrapping.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            "from elsewhere import Path\n"
            's = splitsources.read("src/a.rs")\n'
            'maps = Path("/proc/self/maps").read_text()\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_scope_gated_bound_read_refuses(self):
        # A bound (non-parameter) read in a scope with unproven
        # path construction refuses through the scope gate.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            's = splitsources.read("src/a.rs")\n'
            "q = ROOT / name\n"
            'p = "x"\n'
            "t = p.read_text()\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)
        self.assertIn("unproven path construction nearby", out)

    def test_scope_gated_function_read_refuses(self):
        # Function twin: a bound read in a function with unproven
        # path construction refuses through the function gate.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            "def load():\n"
            '    s = splitsources.read("src/a.rs")\n'
            "    q = ROOT / name\n"
            '    p = "x"\n'
            "    t = p.read_text()\n"
            "    return t\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)
        self.assertIn("unproven path construction nearby", out)

    def test_augmented_assignment_taints(self):
        # `p += x` rebuilds p unprovably: the read refuses even
        # though p was first bound to a literal.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            's = splitsources.read("src/a.rs")\n'
            'p = "x"\n'
            "p += name\n"
            "t = p.read_text()\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)

    def test_scope_gated_bound_read_refuses_rust(self):
        # Rust twin: a bound read in a function with unproven
        # path construction refuses through the scope gate.
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            "fn a() {\n"
            '    let s = split_sources::read("src/a.rs");\n'
            '    let base = std::path::PathBuf::from("x");\n'
            "    let q = base.join(name);\n"
            '    let p = "y";\n'
            "    let t = std::fs::read_to_string(p);\n"
            "}\n"
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)
        self.assertIn("unproven path construction nearby", out)

    def test_rust_param_read_refuses_in_clean_scope(self):
        # A parameter read refuses unconditionally, even with no
        # other trigger in scope (pins Rust param recording; the
        # leading line keeps the fn off offset 0).
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            "use std::fs;\n"
            "fn a(path: &str) {\n"
            '    let s = split_sources::read("src/a.rs");\n'
            "    let t = std::fs::read_to_string(path);\n"
            "}\n"
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)
        self.assertIn("parameter or computed path", out)

    def test_rust_call_shaped_arg_refuses(self):
        # A computed call-shaped read argument refuses without
        # consulting bindings (arg shape alone is unprovable).
        base = 'fn a() { let x = read("src/a.rs"); }\n'
        head = (
            "fn a() {\n"
            '    let s = split_sources::read("src/a.rs");\n'
            "    let t = std::fs::read_to_string(make_path());\n"
            "}\n"
        )
        rows = [["tests/o.rs", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.rs": base}, {"tests/o.rs": head}, rows)
        code, out = self._check(root)
        self.assertNotEqual(code, 0)
        self.assertIn("refusal (variable-read)", out)
        self.assertIn("parameter or computed path", out)

    def test_fstring_suffix_read_stays_silent(self):
        # An f-string read with a proven non-.rs trailing literal
        # is not a swap read (pins the suffix layer itself).
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            "def load(directory):\n"
            '    s = splitsources.read("src/a.rs")\n'
            '    cfg = open(f"{directory}/cfg.json").read()\n'
            "    return s, cfg\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_proven_suffix_read_stays_silent(self):
        # A read whose path provably ends in a non-.rs suffix is
        # not a swap read even beside unproven construction.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            "def load(sub):\n"
            '    s = splitsources.read("src/a.rs")\n'
            '    cfg = json.loads((ROOT / sub / "cfg.json").read_text())\n'
            "    return s, cfg\n"
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)

    def test_proc_literal_read_stays_silent(self):
        # Path("/proc/self/maps") is a literal non-swap path
        # through a transparent wrapper: silent, not a refusal.
        base = 't = (ROOT / "src/a.rs").read_text()\n'
        head = (
            "import splitsources\n"
            's = splitsources.read("src/a.rs")\n'
            'maps = Path("/proc/self/maps").read_text()\n'
        )
        rows = [["scripts/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"scripts/o.py": base}, {"scripts/o.py": head}, rows)
        code, out = self._check(root)
        self.assertEqual(code, 0, out)


class LanguageProbeTests(unittest.TestCase):
    def test_classify_by_content_not_extension(self):
        rs = 'fn main() {\n    let a = read("src/a.rs");\n}\n'
        self.assertIn("rs", rsc._classify_langs(rs))
        py = 'import sys\ndef f():\n    return 1\n'
        self.assertIn("py", rsc._classify_langs(py))
        sh = '#!/bin/sh\ngrep -q x src/a.rs\n'
        self.assertIn("sh", rsc._classify_langs(sh))
        sh_func = 'job() {\n    grep -q x src/a.rs\n}\n'
        self.assertIn("sh", rsc._classify_langs(sh_func))
        self.assertEqual(rsc._classify_langs('{"file": "src/a.rs"}\n'), set())
        self.assertEqual(rsc._classify_langs('# prose about src/a.rs\n'), set())

    def test_run_block_bodies_map_lines(self):
        content = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: grep -q 'x' src/a.rs\n"
            "      - name: block\n"
            "        run: |\n"
            "          grep -q 'y' src/b.rs\n"
            "          echo done\n"
            "      - uses: actions/x\n"
        )
        bodies = rsc._run_block_bodies(content)
        self.assertEqual(
            [(line, [part.strip() for part in body.split("\n")]) for line, body in bodies],
            [
                (4, ["grep -q 'x' src/a.rs"]),
                (7, ["grep -q 'y' src/b.rs", "echo done"]),
            ],
        )

    def test_shell_enclosing_and_invocations(self):
        content = (
            "#!/bin/sh\n"
            "_src() {\n"
            "    python3 -c 'print(1)'\n"
            "}\n"
            "_src | grep -q x\n"
            "other() {\n"
            "    _src\n"
            "}\n"
        )
        self.assertEqual(rsc._enclosing_function(content, 3, "sh"), "_src")
        self.assertIsNone(rsc._enclosing_function(content, 5, "sh"))
        self.assertEqual(rsc._enclosing_function(content, 7, "sh"), "other")
        self.assertEqual(
            [ln for ln, _ in rsc._sh_invocations(content, "_src")], [5, 7]
        )
        self.assertEqual(rsc._sh_invocations(content, "missing"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
