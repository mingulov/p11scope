#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Advisory forward ownership: every pushed edge is typed, only a false
pure-move claim is red. The native verifier is a stub here; real-tool
negative controls run locally per the lane report."""
import json
import os
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
gate = runpy.run_path(str(ROOT / "scripts/ci/movecheck-advisory.py"))

HEADER = re.compile(
    r"^movecheck-advisory: schema=p11scope-movecheck-advisory/1 "
    r"base=([0-9a-f]{40}) after=([0-9a-f]{40}) pairs=(\d+) move=(\d+) "
    r"ordinary=(\d+) unqualified=(\d+) claims=(\d+) claim_failures=(\d+) "
    r"verdict=(advisory-green|claim-red)$")
EDGE = re.compile(
    r"^movecheck-advisory-edge: parent=[0-9a-f]{40} head=([0-9a-f]{40}) "
    r"disposition=(move|ordinary|unqualified) claimed=(true|false) "
    r"detail=(.+)$")


class AdvisoryTests(unittest.TestCase):
    def git(self, root, *args):
        return subprocess.check_output(["git", "-C", str(root), *args],
                                       text=True).strip()

    def commit(self, root, name, content, message=None):
        (root / name).write_text(content, encoding="utf-8")
        self.git(root, "add", name)
        self.git(root, "commit", "-qm", message or name)
        return self.git(root, "rev-parse", "HEAD")

    def repo(self, path):
        root = path / "repo"
        root.mkdir()
        self.git(root, "init", "-qb", "work")
        self.git(root, "config", "user.name", "test")
        self.git(root, "config", "user.email", "test@example.invalid")
        self.git(root, "config", "commit.gpgsign", "false")
        base = self.commit(root, "unit.rs", "fn one() {}\nfn two() {}\n")
        docadd = self.commit(root, "doc.txt", "notes\n")
        move = self.commit(root, "unit.rs", "fn two() {}\nfn one() {}\n")
        change = self.commit(root, "unit.rs",
                             "fn two() {}\nfn one() {}\nfn three() {}\n")
        docs = self.commit(root, "doc.txt", "notes\nmore\n")
        return root, base, docadd, move, change, docs

    def stub(self, path, move, change):
        tool = path / "verifier"
        tool.write_text(
            "#!" + sys.executable + "\n"
            "import json, sys\n"
            "base, head = sys.argv[2], sys.argv[4]\n"
            f"moves = {json.dumps([move])}\n"
            "if head in moves:\n"
            "    files = [{\"path\": \"unit.rs\", \"status\": \"modified\"}]\n"
            "    items = (2, 2); violations = []; move_only = True; rc = 0\n"
            "else:\n"
            "    files = [{\"path\": \"unit.rs\", \"status\": \"modified\"}]\n"
            "    items = (2, 3); move_only = False; rc = 1\n"
            "    violations = [{\"kind\": \"Added\", \"site\": \"fn three @ unit.rs:3\","
            " \"detail\": \"\"}]\n"
            "print(json.dumps(dict(schema=\"p11scope-movecheck/1\", base=base, head=head,\n"
            "                     files=files, items_base=items[0], items_head=items[1],\n"
            "                     moved=[], allowed=[], renamed_tests=[], pub_in_paths={},\n"
            "                     violations=violations, move_only=move_only)))\n"
            "sys.exit(rc)\n", encoding="utf-8")
        tool.chmod(0o700)
        return tool

    def move_stub_map(self, path, mapping):
        tool = path / "verifier"
        tool.write_text(
            "#!" + sys.executable + "\n"
            "import json, sys\n"
            "base, head = sys.argv[2], sys.argv[4]\n"
            f"reports = {json.dumps(mapping)}\n"
            "files, items = reports[head]\n"
            "move_only = True; rc = 0; violations = []\n"
            "print(json.dumps(dict(schema=\"p11scope-movecheck/1\", base=base, head=head,\n"
            "                     files=files, items_base=items[0], items_head=items[1],\n"
            "                     moved=[], allowed=[], renamed_tests=[], pub_in_paths={},\n"
            "                     violations=violations, move_only=move_only)))\n"
            "sys.exit(rc)\n", encoding="utf-8")
        tool.chmod(0o700)
        return tool

    def move_stub(self, path, heads):
        tool = path / "verifier"
        tool.write_text(
            "#!" + sys.executable + "\n"
            "import json, sys\n"
            "base, head = sys.argv[2], sys.argv[4]\n"
            f"moves = {json.dumps(list(heads))}\n"
            "if head in moves:\n"
            "    files = [{\"path\": \"unit.rs\", \"status\": \"modified\"}]\n"
            "    items = (2, 2); violations = []; move_only = True; rc = 0\n"
            "else:\n"
            "    files = [{\"path\": \"unit.rs\", \"status\": \"modified\"}]\n"
            "    items = (2, 3); move_only = False; rc = 1\n"
            "    violations = [{\"kind\": \"Added\", \"site\": \"fn three @ unit.rs:3\","
            " \"detail\": \"\"}]\n"
            "print(json.dumps(dict(schema=\"p11scope-movecheck/1\", base=base, head=head,\n"
            "                     files=files, items_base=items[0], items_head=items[1],\n"
            "                     moved=[], allowed=[], renamed_tests=[], pub_in_paths={},\n"
            "                     violations=violations, move_only=move_only)))\n"
            "sys.exit(rc)\n", encoding="utf-8")
        tool.chmod(0o700)
        return tool

    def mixed_repo(self, path):
        root = path / "repo"
        root.mkdir()
        self.git(root, "init", "-qb", "work")
        self.git(root, "config", "user.name", "test")
        self.git(root, "config", "user.email", "test@example.invalid")
        self.git(root, "config", "commit.gpgsign", "false")
        (root / "Cargo.toml").write_text('[package]\nname = "mixed"\nversion = "1.0.0"\n')
        (root / "unit.rs").write_text("fn one() {}\nfn two() {}\n")
        (root / "run.sh").write_text("original\n")
        self.git(root, "add", ".")
        self.git(root, "commit", "-qm", "base")
        return root, self.git(root, "rev-parse", "HEAD")

    def advise(self, root, before, after, *args, summary=True):
        env = dict(os.environ)
        out = None
        if summary:
            out = root.parent / "summary.md"
            out.write_text("", encoding="utf-8")
            env["GITHUB_STEP_SUMMARY"] = str(out)
        else:
            env.pop("GITHUB_STEP_SUMMARY", None)
        proc = subprocess.run(
            [sys.executable, "-I",
             str(ROOT / "scripts/ci/movecheck-advisory.py"),
             "--before", before, "--after", after, *map(str, args)],
            cwd=root, capture_output=True, text=True, env=env)
        written = out.read_text(encoding="utf-8") if out else ""
        return proc, written

    def parse(self, proc, written):
        lines = proc.stdout.splitlines()
        self.assertEqual(written, "".join(line + "\n" for line in lines))
        header = HEADER.match(lines[0])
        self.assertIsNotNone(header, proc.stdout + proc.stderr)
        edges = [EDGE.match(line) for line in lines[1:]]
        self.assertTrue(all(edges), proc.stdout)
        base, after, pairs, moves, ordinary, unqualified, claims, failures, verdict = header.groups()
        tallies = {"move": 0, "ordinary": 0, "unqualified": 0}
        for edge in edges:
            tallies[edge.group(2)] += 1
        self.assertEqual(
            (int(pairs), int(moves), int(ordinary), int(unqualified), int(claims)),
            (len(edges), tallies["move"], tallies["ordinary"],
             tallies["unqualified"],
             sum(edge.group(3) == "true" for edge in edges)))
        return header, edges

    def test_unclaimed_range_is_green_with_typed_dispositions(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, base, docadd, move, change, docs = self.repo(path)
            tool = self.stub(path, move, change)
            proc, written = self.advise(root, base, docs, "--tool", tool)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            header, edges = self.parse(proc, written)
            self.assertEqual(header.group(9), "advisory-green")
            self.assertEqual(
                [(edge.group(1), edge.group(2), edge.group(4)) for edge in edges],
                [(docadd, "ordinary", "no-rust-or-cargo-change"),
                 (move, "move", "move-only"),
                 (change, "unqualified", "unqualified: ownership-shaped edge "
                  "did not verify; preserve the typed result"),
                 (docs, "ordinary", "no-rust-or-cargo-change")])

    def test_false_pure_move_claim_fails_while_a_true_claim_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root = path / "repo"
            root.mkdir()
            self.git(root, "init", "-qb", "work")
            self.git(root, "config", "user.name", "test")
            self.git(root, "config", "user.email", "test@example.invalid")
            self.git(root, "config", "commit.gpgsign", "false")
            base = self.commit(root, "unit.rs", "fn one() {}\nfn two() {}\n")
            move = self.commit(root, "unit.rs", "fn two() {}\nfn one() {}\n",
                               "reorder\n\nSplit: pure-move\n")
            tool = self.stub(path, move, "0" * 40)
            proc, written = self.advise(root, base, move, "--tool", tool)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            header, edges = self.parse(proc, written)
            self.assertEqual((header.group(7), header.group(8),
                              header.group(9)), ("1", "0", "advisory-green"))
            change = self.commit(root, "unit.rs",
                                 "fn two() {}\nfn one() {}\nfn three() {}\n",
                                 "behavior\n\nSplit: pure-move\n")
            tool = self.stub(path, move, change)
            proc, written = self.advise(root, base, change, "--tool", tool)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            header, edges = self.parse(proc, written)
            self.assertEqual((header.group(7), header.group(8),
                              header.group(9)), ("2", "1", "claim-red"))
            self.assertIn(change, proc.stderr)
            self.assertIn("Split: pure-move", proc.stderr)

    def test_claim_on_a_non_rust_edge_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root = path / "repo"
            root.mkdir()
            self.git(root, "init", "-qb", "work")
            self.git(root, "config", "user.name", "test")
            self.git(root, "config", "user.email", "test@example.invalid")
            self.git(root, "config", "commit.gpgsign", "false")
            base = self.commit(root, "doc.txt", "notes\n")
            docs = self.commit(root, "doc.txt", "notes\nmore\n",
                               "docs\n\nSplit: pure-move\n")
            tool = self.stub(path, "0" * 40, "0" * 40)
            proc, written = self.advise(root, base, docs, "--tool", tool)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            header, edges = self.parse(proc, written)
            self.assertEqual(edges[0].group(2), "ordinary")
            self.assertEqual(header.group(9), "claim-red")

    def test_mixed_cargo_move_is_unqualified_with_and_without_claim(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, base = self.mixed_repo(path)
            (root / "Cargo.toml").write_text('[package]\nname = "mixed"\nversion = "1.0.1"\n')
            (root / "unit.rs").write_text("fn two() {}\nfn one() {}\n")
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "reorder")
            plain = self.git(root, "rev-parse", "HEAD")
            (root / "Cargo.toml").write_text('[package]\nname = "mixed"\nversion = "1.0.2"\n')
            (root / "unit.rs").write_text("fn one() {}\nfn two() {}\n")
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "reorder\n\nSplit: pure-move\n")
            claimed = self.git(root, "rev-parse", "HEAD")
            tool = self.move_stub(path, (plain, claimed))
            proc, written = self.advise(root, base, claimed, "--tool", tool)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            header, edges = self.parse(proc, written)
            self.assertEqual((header.group(3), header.group(4),
                              header.group(7), header.group(8),
                              header.group(9)),
                             ("2", "0", "1", "1", "claim-red"))
            self.assertEqual(
                [(edge.group(1), edge.group(2), edge.group(3), edge.group(4))
                 for edge in edges],
                [(plain, "unqualified", "false",
                  "unqualified: mixed edge: Cargo changes accompany the Rust "
                  "move (1 file)"),
                 (claimed, "unqualified", "true",
                  "unqualified: mixed edge: Cargo changes accompany the Rust "
                  "move (1 file)")])

    def test_mixed_non_rust_move_is_unqualified_with_and_without_claim(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, base = self.mixed_repo(path)
            (root / "run.sh").write_text("echo one\n")
            (root / "unit.rs").write_text("fn two() {}\nfn one() {}\n")
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "reorder")
            plain = self.git(root, "rev-parse", "HEAD")
            (root / "run.sh").write_text("echo two\n")
            (root / "unit.rs").write_text("fn one() {}\nfn two() {}\n")
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "reorder\n\nSplit: pure-move\n")
            claimed = self.git(root, "rev-parse", "HEAD")
            tool = self.move_stub(path, (plain, claimed))
            proc, written = self.advise(root, base, claimed, "--tool", tool)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            header, edges = self.parse(proc, written)
            self.assertEqual((header.group(3), header.group(4),
                              header.group(7), header.group(8),
                              header.group(9)),
                             ("2", "0", "1", "1", "claim-red"))
            self.assertEqual(
                [(edge.group(1), edge.group(2), edge.group(3), edge.group(4))
                 for edge in edges],
                [(plain, "unqualified", "false",
                  "unqualified: mixed edge: paths outside the move proof "
                  "(1 path)"),
                 (claimed, "unqualified", "true",
                  "unqualified: mixed edge: paths outside the move proof "
                  "(1 path)")])

    def test_mixed_cargo_and_non_rust_move_names_both(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, base = self.mixed_repo(path)
            (root / "Cargo.toml").write_text('[package]\nname = "mixed"\nversion = "1.0.1"\n')
            (root / "run.sh").write_text("echo behavior-change\n")
            (root / "unit.rs").write_text("fn two() {}\nfn one() {}\n")
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "reorder\n\nSplit: pure-move\n")
            head = self.git(root, "rev-parse", "HEAD")
            tool = self.move_stub(path, (head,))
            proc, written = self.advise(root, base, head, "--tool", tool)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            _, edges = self.parse(proc, written)
            self.assertEqual(
                [(item.group(2), item.group(4)) for item in edges],
                [("unqualified",
                  "unqualified: mixed edge: Cargo changes accompany the Rust "
                  "move (1 file); paths outside the move proof (1 path)")])

    def test_mode_only_rust_change_is_unqualified_with_and_without_claim(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root = path / "repo"
            root.mkdir()
            self.git(root, "init", "-qb", "work")
            self.git(root, "config", "user.name", "test")
            self.git(root, "config", "user.email", "test@example.invalid")
            self.git(root, "config", "commit.gpgsign", "false")
            base = self.commit(root, "unit.rs", "fn one() {}\nfn two() {}\n")
            (root / "unit.rs").chmod(0o755)
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "chmod")
            plain = self.git(root, "rev-parse", "HEAD")
            (root / "unit.rs").chmod(0o644)
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "chmod\n\nSplit: pure-move\n")
            claimed = self.git(root, "rev-parse", "HEAD")
            entry = [[{"path": "unit.rs", "status": "modified"}], [2, 2]]
            tool = self.move_stub_map(path, {plain: entry, claimed: entry})
            proc, written = self.advise(root, base, claimed, "--tool", tool)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            header, edges = self.parse(proc, written)
            self.assertEqual((header.group(3), header.group(4),
                              header.group(7), header.group(8),
                              header.group(9)),
                             ("2", "0", "1", "1", "claim-red"))
            self.assertEqual(
                [(edge.group(1), edge.group(2), edge.group(3), edge.group(4))
                 for edge in edges],
                [(plain, "unqualified", "false",
                  "unqualified: mixed edge: file modes changed (1 path)"),
                 (claimed, "unqualified", "true",
                  "unqualified: mixed edge: file modes changed (1 path)")])

    def test_mode_and_reorder_is_unqualified_with_and_without_claim(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root = path / "repo"
            root.mkdir()
            self.git(root, "init", "-qb", "work")
            self.git(root, "config", "user.name", "test")
            self.git(root, "config", "user.email", "test@example.invalid")
            self.git(root, "config", "commit.gpgsign", "false")
            base = self.commit(root, "unit.rs", "fn one() {}\nfn two() {}\n")
            (root / "unit.rs").write_text("fn two() {}\nfn one() {}\n")
            (root / "unit.rs").chmod(0o755)
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "reorder")
            plain = self.git(root, "rev-parse", "HEAD")
            (root / "unit.rs").write_text("fn one() {}\nfn two() {}\n")
            (root / "unit.rs").chmod(0o644)
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "reorder\n\nSplit: pure-move\n")
            claimed = self.git(root, "rev-parse", "HEAD")
            entry = [[{"path": "unit.rs", "status": "modified"}], [2, 2]]
            tool = self.move_stub_map(path, {plain: entry, claimed: entry})
            proc, written = self.advise(root, base, claimed, "--tool", tool)
            self.assertEqual(proc.returncode, 1, proc.stdout)
            _, edges = self.parse(proc, written)
            self.assertEqual(
                [(edge.group(2), edge.group(4)) for edge in edges],
                [("unqualified",
                  "unqualified: mixed edge: file modes changed (1 path)"),
                 ("unqualified",
                  "unqualified: mixed edge: file modes changed (1 path)")])

    def test_added_and_deleted_rust_files_are_not_mode_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root = path / "repo"
            root.mkdir()
            self.git(root, "init", "-qb", "work")
            self.git(root, "config", "user.name", "test")
            self.git(root, "config", "user.email", "test@example.invalid")
            self.git(root, "config", "commit.gpgsign", "false")
            base = self.commit(root, "unit.rs", "fn one() {}\nfn two() {}\n")
            (root / "unit.rs").write_text("fn two() {}\nfn one() {}\n")
            (root / "new.rs").write_text("fn new() {}\n")
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "add\n\nSplit: pure-move\n")
            added = self.git(root, "rev-parse", "HEAD")
            self.git(root, "rm", "-q", "new.rs")
            (root / "unit.rs").write_text("fn one() {}\nfn two() {}\n")
            self.git(root, "add", ".")
            self.git(root, "commit", "-qm", "drop\n\nSplit: pure-move\n")
            deleted = self.git(root, "rev-parse", "HEAD")
            tool = self.move_stub_map(path, {
                added: [[{"path": "unit.rs", "status": "modified"},
                         {"path": "new.rs", "status": "added"}], [2, 3]],
                deleted: [[{"path": "unit.rs", "status": "modified"},
                           {"path": "new.rs", "status": "deleted"}], [3, 2]],
            })
            proc, written = self.advise(root, base, deleted, "--tool", tool)
            self.assertEqual(proc.returncode, 0, proc.stdout)
            header, edges = self.parse(proc, written)
            self.assertEqual((header.group(3), header.group(4),
                              header.group(7), header.group(8),
                              header.group(9)),
                             ("2", "2", "2", "0", "advisory-green"))

    def test_full_census_rejects_malformed_rows(self):
        from unittest import mock
        good = (b":100644 100755 " + b"a" * 40 + b" " + b"b" * 40 +
                b" M\0unit.rs\0")
        with mock.patch.object(gate["fwd"], "git", return_value=good):
            self.assertEqual(gate["full_rows"](Path("."), "a" * 40, "b" * 40),
                             {"unit.rs": ("M", "100644", "100755")})
        bads = (
            good[:-1],
            b":100644 100755 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0",
            good + b"trailing\0",
            good.replace(b" M\0", b" Q\0"),
            good.replace(b"100755", b"999999"),
            good.replace(b"a" * 40, b"z" * 40),
            good.replace(b"unit.rs\0", b"\0"),
            good + good,
            b":100644 M\0unit.rs\0",
            b"X100644 100755 " + b"a" * 40 + b" " + b"b" * 40 + b" M\0unit.rs\0",
            b":100644 100755 " + b"a" * 40 + b" " + b"b" * 40 + b" M EXTRA\0unit.rs\0",
        )
        for index, raw in enumerate(bads):
            with self.subTest(index=index), self.assertRaises(ValueError):
                with mock.patch.object(gate["fwd"], "git", return_value=raw):
                    gate["full_rows"](Path("."), "a" * 40, "b" * 40)

    def test_zero_or_unknown_before_falls_back_to_dev_merge_base(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, base, docadd, move, change, docs = self.repo(path)
            self.git(root, "branch", "dev/v0.8.2", base)
            tool = self.stub(path, move, change)
            for before in ("0" * 40, "deadbeef" * 5):
                with self.subTest(before=before):
                    proc, written = self.advise(root, before, docs,
                                                "--tool", tool)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    header, _ = self.parse(proc, written)
                    self.assertEqual(header.group(1), base)
            self.git(root, "branch", "-D", "dev/v0.8.2")
            proc, _ = self.advise(root, "0" * 40, docs, "--tool", tool,
                                  summary=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("needs dev/v0.8.2", proc.stderr)

    def test_rewritten_before_falls_back_to_its_merge_base(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, base, docadd, move, change, docs = self.repo(path)
            self.git(root, "checkout", "-qb", "side", base)
            side = self.commit(root, "side.txt", "side\n")
            self.git(root, "checkout", "-q", "work")
            tool = self.stub(path, move, change)
            proc, written = self.advise(root, side, docs, "--tool", tool)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            header, _ = self.parse(proc, written)
            self.assertEqual(header.group(1), base)

    def test_missing_tool_leaves_rust_edges_unqualified(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, base, docadd, move, change, docs = self.repo(path)
            proc, written = self.advise(root, base, change)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            _, edges = self.parse(proc, written)
            self.assertEqual(
                [edge.group(2) for edge in edges],
                ["ordinary", "unqualified", "unqualified"])
            self.assertIn("no movecheck executable supplied",
                          edges[1].group(4))

    def test_claim_requires_a_real_git_trailer(self):
        cases = (
            ("real trailing trailer", "x\n\nSplit: pure-move\n", True),
            ("trailing whitespace trimmed by git", "x\n\nSplit: pure-move  \n", True),
            ("mid-body line with prose after",
             "docs\n\nSplit: pure-move\n\nThis paragraph explains the line "
             "above is documentation, not a claim.\n", False),
            ("indented example", "x\n\nExample:\n\n    Split: pure-move\n", False),
            ("different value", "x\n\nSplit: not-pure-move\n", False),
            ("prose on one line", "x\n\ndo not add Split: pure-move lightly\n", False),
            ("multiline value starting with pure-move",
             "x\n\nSplit: pure-move\n continuation that makes the value longer\n",
             False),
            ("vertical tab inside value", "x\n\nSplit: pure-move\x0bmore\n", False),
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.git(root, "init", "-qb", "work")
            self.git(root, "config", "user.name", "test")
            self.git(root, "config", "user.email", "test@example.invalid")
            self.git(root, "config", "commit.gpgsign", "false")
            for index, (label, message, claimed) in enumerate(cases):
                with self.subTest(label=label):
                    sha = self.commit(root, f"f{index}", "x\n", message)
                    self.assertEqual(gate["has_pure_move_claim"](root, sha), claimed)
                    body = subprocess.check_output(
                        ["git", "-C", str(root), "log", "-1", "--format=%B", sha],
                        text=True)
                    parsed = subprocess.run(
                        ["git", "interpret-trailers", "--parse"], input=body,
                        capture_output=True, text=True).stdout
                    self.assertEqual("Split: pure-move" in parsed.split("\n"), claimed)

    def test_prose_line_is_not_a_claim_end_to_end(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root = path / "repo"
            root.mkdir()
            self.git(root, "init", "-qb", "work")
            self.git(root, "config", "user.name", "test")
            self.git(root, "config", "user.email", "test@example.invalid")
            self.git(root, "config", "commit.gpgsign", "false")
            base = self.commit(root, "doc.txt", "notes\n")
            head = self.commit(root, "doc.txt", "notes\nmore\n",
                               "docs update\n\nSplit: pure-move\n\nThis paragraph "
                               "explains that the line above is only "
                               "documentation text, not a pure-move claim.\n")
            proc, written = self.advise(root, base, head)
            self.assertEqual(proc.returncode, 0, proc.stdout)
            header, edges = self.parse(proc, written)
            self.assertEqual((header.group(7), header.group(9)), ("0", "advisory-green"))
            self.assertEqual(edges[0].group(3), "false")


if __name__ == "__main__":
    unittest.main()
