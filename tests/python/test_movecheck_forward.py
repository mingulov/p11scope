#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Forward proof must cover actual Git edges, including merge inputs."""
import copy
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
gate = runpy.run_path(str(ROOT / "scripts/ci/movecheck-forward.py"))

class ForwardMovecheckTests(unittest.TestCase):
    def git(self, root, *args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

    def commit(self, root, name, content):
        (root / name).write_text(content, encoding="utf-8")
        self.git(root, "add", name)
        self.git(root, "commit", "-qm", name)
        return self.git(root, "rev-parse", "HEAD")

    def test_graph_covers_both_ancestries_and_merge_delta(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            self.git(path, "init", "-qb", "work")
            self.git(path, "config", "user.name", "test")
            self.git(path, "config", "user.email", "test@example.invalid")
            end = self.commit(path, "base", "base")
            self.git(path, "branch", "side")
            left = self.commit(path, "left", "left")
            self.git(path, "checkout", "-q", "side")
            right = self.commit(path, "right.rs", "fn right() {}")
            self.git(path, "checkout", "-q", "work")
            self.git(path, "merge", "--no-ff", "-qm", "merge proof", "side")
            merge = self.git(path, "rev-parse", "HEAD")
            pairs = gate["forward_pairs"](path, end, merge)
            self.assertEqual(set(pairs), {(end, left), (end, right), (left, merge)})
            self.assertEqual(gate["candidate_paths"](path, end, left), {})
            self.assertEqual(gate["candidate_paths"](path, left, merge), {"right.rs": "A"})
            with self.assertRaises(ValueError):
                gate["forward_pairs"](path, right, left)

    def test_reported_comment_edits_have_a_separate_non_move_disposition(self):
        report = {"schema": "p11scope-movecheck/1", "base": "a"*40, "head": "b"*40,
                  "files": [{"path":"shape.rs","status":"modified"}],
                  "items_base":1,"items_head":1,"moved":[],"allowed":[],
                  "renamed_tests":[],"pub_in_paths":{},
                  "violations":[{"kind":"CommentLost","site":"comment @ shape.rs:1","detail":"gained comment"}],
                  "move_only":False}
        args = ("a"*40, "b"*40, {"shape.rs":"M"})
        self.assertEqual(gate["classify"](*args, 1, report), "ordinary-in-place")
        resolved = {**report, "violations":[], "move_only":True}
        self.assertEqual(gate["classify"](*args, 0, resolved), "move-only")
        for update in ({"head":"c"*40}, {"files":[]}, {"schema":"other"}, {"allowed":[{}]},
                       {"violations":[{"kind":"Missing","site":"x","detail":""}]},
                       {"moved":[{"name":"n"}]}, {"items_head":2}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                gate["classify"](*args, 1, {**report, **update})

    def test_changed_tokens_are_not_an_in_place_owner_certificate(self):
        # The real verifier uses ChangedTokens for different tokens without
        # requiring the same file or canonical envelope. Equal counts cannot
        # certify either cross-file or same-file inline-module changes.
        paths = {"src/one.rs": "M", "src/two.rs": "M"}
        report = {"schema": "p11scope-movecheck/1", "base": "a"*40, "head": "b"*40,
                  "files": [{"path":path,"status":"modified"} for path in paths],
                  "items_base":2,"items_head":2,"moved":[],"allowed":[],
                  "renamed_tests":[],"pub_in_paths":{},"move_only":False}
        for target in ("src/two.rs:6", "src/one.rs:6"):
            changed = {"kind":"ChangedTokens","site":"fn kept @ src/one.rs:2 -> " + target,"detail":""}
            with self.subTest(target=target), self.assertRaises(ValueError):
                gate["classify"]("a"*40, "b"*40, paths, 1, {**report,"violations":[changed]})

    def test_executed_pairs_cannot_be_substituted_or_skipped(self):
        pairs = [("a"*40,"b"*40), ("b"*40,"c"*40)]
        good = [{"parent":x,"head":y,"status":"ordinary-in-place"} for x,y in pairs]
        gate["complete"](pairs, good)
        for bad in (good[:-1], [good[0],good[0]], [good[0],{**good[1],"status":"skipped"}],
                    [good[0],{**good[1],"head":"f"*40}]):
            with self.assertRaises(ValueError):
                gate["complete"](pairs, bad)
