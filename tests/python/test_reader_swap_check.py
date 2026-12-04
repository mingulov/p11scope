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

    def test_unparseable_include_yields_empty_target_row(self):
        content = 'fn a() { let x = include_str!(concat!("a", ".rs")); }\n'
        rows = [
            row for row in rsc._scan_rust_file(content) if row[1] == "include_str_rs"
        ]
        self.assertEqual(rows, [(1, "include_str_rs", "")])


class MatchUnitTests(unittest.TestCase):
    def test_extract_calls_finds_multiline_and_indirect(self):
        content = (
            'let a = split_sources::read("src/a.rs");\n'
            'let b = split_sources::read(\n'
            '    "src/b.rs",\n'
            ");\n"
            'let c = split_sources::read(path).to_owned();\n'
        )
        calls = rsc._extract_calls(content)
        self.assertEqual(
            [(ln, fam, kind, val) for ln, fam, kind, val, _ in calls],
            [
                (1, "read", "literal", "src/a.rs"),
                (2, "read", "literal", "src/b.rs"),
                (5, "read", "other", "path).to_owned();"),
            ],
        )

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

    def _make_repo(self, base_files, head_files, tsv_rows):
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
            "def helper(path):\n"
            "    return splitsources.read(str(Path(path).relative_to(ROOT)))\n"
            "def use_a():\n"
            "    return helper(A_RS)\n"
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
            "fn read(path: &str) -> String { std::fs::read_to_string(path).unwrap() }\n"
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
        self.assertIn("unswapped reader", out)

    def test_identical_tree_is_red(self):
        base = 'x = (ROOT / "src" / "a.rs").read_text()\n'
        rows = [["tests/o.py", "1", "rs_literal", "src/a.rs", "swap", "r"]]
        root = self._make_repo({"tests/o.py": base}, None, rows)
        code, out = self._check(root, base="HEAD", head="HEAD")
        self.assertNotEqual(code, 0)
        self.assertIn("unswapped reader", out)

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
        self.assertIn("stay reader crates/ebpf/src/main.rs reached through helper read", out)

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
        self.assertIn("cannot resolve", out)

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
        self.assertIn("no callers found", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
