#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Forward proof must cover actual Git edges, including merge inputs."""
import hashlib
import json
import os
import sys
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

    def receipt_fixture(self, directory):
        root = directory / "repo"
        root.mkdir()
        self.git(root, "init", "-qb", "work")
        self.git(root, "config", "user.name", "test")
        self.git(root, "config", "user.email", "test@example.invalid")
        self.git(root, "config", "commit.gpgsign", "false")
        base = self.commit(root, "unit.rs", "fn unit() {}\n")
        self.git(root, "branch", "side")
        first = self.commit(root, "unit.rs", "fn unit() { }\n")
        self.git(root, "checkout", "-q", "side")
        side = self.commit(root, "detail.rs", "fn detail() {}\n")
        self.git(root, "checkout", "-q", "work")
        self.git(root, "merge", "--no-ff", "-qm", "merge proof", "side")
        merge = self.git(root, "rev-parse", "HEAD")
        # A finite verifier-protocol fixture: Git histories, the production
        # forward entry point and receipt checks are real. Native movecheck
        # classification is deliberately outside this fixture.
        tool = directory / "verifier"
        calls = directory / "calls"
        reports = {
            (base, first): [{"path": "unit.rs", "status": "modified"}],
            (base, side): [{"path": "detail.rs", "status": "added"}],
            (first, merge): [{"path": "detail.rs", "status": "added"}],
        }
        tool.write_text(f"""#!{sys.executable}
import json, sys
base, head = sys.argv[2], sys.argv[4]
with open({str(calls)!r}, "a") as out:
    print(base, head, file=out)
files = {reports!r}[base, head]
print(json.dumps(dict(schema="p11scope-movecheck/1", base=base, head=head,
                     files=files, items_base=1, items_head=1, moved=[],
                     allowed=[], renamed_tests=[], pub_in_paths={{}},
                     violations=[], move_only=True)))
""", encoding="utf-8")
        tool.chmod(0o700)
        return root, tool, calls, base, first, side, merge

    def audit(self, root, base, tool, *args):
        return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/ci/movecheck-forward.py"),
                               base, str(tool), *map(str, args)], cwd=root, capture_output=True, text=True)

    def test_complete_native_receipts_reuse_only_identical_git_edges(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, tool, calls, base, first, side, merge = self.receipt_fixture(path)
            before, cold, warm = (path / label for label in ("before", "cold", "warm"))
            self.git(root, "checkout", "-q", first)
            one = self.audit(root, base, tool, "--write-receipt", before)
            self.assertEqual(one.returncode, 0, one.stderr)
            old_pin = hashlib.sha256(before.read_bytes()).hexdigest()
            self.git(root, "checkout", "-q", merge)
            calls.unlink()
            result = self.audit(root, base, tool, "--write-receipt", cold)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertCountEqual(
                calls.read_text().splitlines(), [f"{base} {first}", f"{base} {side}", f"{first} {merge}"])
            calls.unlink()
            result = self.audit(root, base, tool, "--write-receipt", warm,
                                "--prior-receipt", before, "--prior-sha256", old_pin)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertCountEqual(calls.read_text().splitlines(), [f"{base} {side}", f"{first} {merge}"])
            self.assertEqual(cold.read_bytes(), warm.read_bytes())

    def test_incomplete_or_substituted_receipt_refuses_even_with_matching_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, tool, calls, base, first, side, merge = self.receipt_fixture(path)
            good = path / "good"
            self.assertEqual(self.audit(root, base, tool, "--write-receipt", good).returncode, 0)
            original = good.read_bytes()
            def mutate(fn):
                doc = json.loads(original)
                fn(doc)
                return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()
            cases = (
                ("truncated", original[:-1], "complete receipt"),
                ("missing", mutate(lambda d: d["results"].pop()), "incomplete"),
                ("substitution", mutate(lambda d: d["results"].__setitem__(1, d["results"][0])), "incomplete"),
                ("skip", mutate(lambda d: d["results"][1].__setitem__("status", "skipped")), "incomplete"),
                ("missing-native", mutate(lambda d: d["results"][1].__setitem__("proof", None)), "native evidence"),
                ("changed-paths", mutate(lambda d: d["results"][1].__setitem__("paths", {})), "path census"),
                ("changed-validator", mutate(lambda d: d.__setitem__("validator_sha256", "0" * 64)), "identity"),
            )
            for label, blob, reason in cases:
                with self.subTest(label=label):
                    bad, out = path / label, path / (label + ".out")
                    bad.write_bytes(blob)
                    calls.unlink(missing_ok=True)
                    refused = self.audit(root, base, tool, "--write-receipt", out,
                                         "--prior-receipt", bad, "--prior-sha256", hashlib.sha256(blob).hexdigest())
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertIn(reason, refused.stderr)
                    self.assertFalse(out.exists())
                    self.assertFalse(calls.exists())
            calls.unlink(missing_ok=True)
            out = path / "tool-changed"
            tool.write_text(tool.read_text() + "\n# rebuilt different tool identity\n")
            refused = self.audit(root, base, tool, "--write-receipt", out,
                                 "--prior-receipt", good, "--prior-sha256", hashlib.sha256(original).hexdigest())
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("identity", refused.stderr)
            self.assertFalse(out.exists())
            self.assertFalse(calls.exists())

    def test_wrong_digest_nonancestor_or_grafts_cannot_reuse_old_success(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root, tool, calls, base, first, side, merge = self.receipt_fixture(path)
            good = path / "good"
            self.assertEqual(self.audit(root, base, tool, "--write-receipt", good).returncode, 0)
            pin = hashlib.sha256(good.read_bytes()).hexdigest()
            calls.unlink()
            result = self.audit(root, base, tool, "--prior-receipt", good, "--prior-sha256", "0" * 64)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("independently supplied SHA-256 pin", result.stderr)
            self.git(root, "checkout", "-q", first)
            result = self.audit(root, base, tool, "--prior-receipt", good, "--prior-sha256", pin)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not an ancestor", result.stderr)
            (root / ".git/info/grafts").write_text(f"{first} {side}\n")
            result = self.audit(root, base, tool, "--census")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("grafted Git history", result.stderr)
            self.assertFalse(calls.exists())

    def test_incomplete_nested_native_reports_are_not_green(self):
        report = {"schema": "p11scope-movecheck/1", "base": "a"*40, "head": "b"*40,
                  "files": [{"path":"shape.rs","status":"modified"}],
                  "items_base":1,"items_head":1,"move_only":True,
                  "moved":[],"allowed":[],"renamed_tests":[],"pub_in_paths":{},"violations":[]}
        args = ("a"*40, "b"*40, {"shape.rs":"M"}, 0)
        self.assertEqual(gate["classify"](*args, report), "move-only")
        for update in ({"moved":[{"name":"only a name"}]}, {"allowed":[{}]},
                       {"renamed_tests":[{"name":"only a name"}]},
                       {"pub_in_paths":{"src/lib.rs":None}}, {"files":[{"path":"shape.rs","status":"modified","extra":0}]}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                gate["classify"](*args, {**report, **update})

    def native_test_only_routing(self):
        tool = Path(os.environ["P11_MOVE_FORWARD_TEST_OWNER"])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            root = path / "repo"
            root.mkdir()
            self.git(root, "init", "-qb", "work")
            self.git(root, "config", "user.name", "test")
            self.git(root, "config", "user.email", "test@example.invalid")
            self.git(root, "config", "commit.gpgsign", "false")
            (root / "src").mkdir()
            (root / "Cargo.toml").write_text('[package]\nname = "ordinary-owner"\nversion = "1.0.0"\n')
            (root / "src/lib.rs").write_text("#[cfg(test)]\nmod probe;\n")
            self.git(root, "add", ".")
            self.commit(root, "src/probe.rs", "use std::collections::BTreeMap;\nfn same() -> u8 { const VAL: u8 = 1; struct Local { a: u8 } VAL }\n")
            base = self.git(root, "rev-parse", "HEAD")
            good = ("use std::collections::{BTreeMap, BTreeSet};\nfn same() -> u8 { const VAL: u8 = 1; struct Local { a: u8, b: u8 } VAL + 1 }\n"
                    "const EXTRA: u8 = 3;\n#[test] fn check() { assert_eq!(same(), 2); }\n"
                    "#[allow(clippy::too_many_arguments)] fn test_helper() {}\n")
            self.commit(root, "src/probe.rs", good)
            receipt = path / "ok"
            passed = self.audit(root, base, tool, "--test-owner-tool", tool, "--write-receipt", receipt)
            self.assertEqual(passed.returncode, 0, passed.stderr)
            row, = json.loads(receipt.read_bytes())["results"]
            self.assertEqual(row["status"], "ordinary-test-edit")
            self.assertEqual(row["proof"]["rc"], 1)
            native = json.loads(row["proof"]["stdout"])
            self.assertFalse(native["report"]["move_only"])
            self.assertEqual(native["test_owner"]["kept"], 1)
            self.assertEqual(native["test_owner"]["added"], 3)
            self.assertEqual(native["test_owner"]["local_fields_added"], 1)

            # A source change coupled with loader, cross-file, or owner
            # identity changes is not an ordinary single-owner test edit.
            for index, files in enumerate((
                {"src/probe.rs": good, "src/lib.rs": "mod probe;\n"},
                {"src/probe.rs": good, "README": "different path also changed\n"},
                {"src/probe.rs": good.replace("fn same()", "pub fn same()")},
                {"src/probe.rs": good.replace("fn same() -> u8 { const VAL: u8 = 1; struct Local { a: u8, b: u8 } VAL + 1 }", "mod child { fn same() -> u8 { 2 } }")},
                {"src/probe.rs": good.replace("BTreeMap, BTreeSet", "BTreeSet")},
                {"src/probe.rs": good.replace("const VAL: u8 = 1;", "const VAL: u8 = 2;")},
                {"src/probe.rs": good.replace("struct Local { a: u8, b: u8 }", "{ struct Local { a: u8, b: u8 } }")},
                {"src/probe.rs": good.replace("const EXTRA: u8 = 3;", "#[cfg(unix)] const EXTRA: u8 = 3;")},
                {"src/probe.rs": good.replace("a: u8, b: u8", "a: u16, b: u8")},
                {"src/probe.rs": good.replace("a: u8, b: u8", "b: u8, a: u8")},
                {"src/probe.rs": good.replace("a: u8, b: u8", "a: u8, pub b: u8")},
                {"src/probe.rs": good.replace("allow(clippy::too_many_arguments)", "cfg(unix)")},
            )):
                with self.subTest(files=files):
                    self.git(root, "checkout", "--detach", "-q", base)
                    for name, body in files.items():
                        (root / name).write_text(body)
                    self.git(root, "add", ".")
                    self.git(root, "commit", "-qm", "negative")
                    refused = self.audit(root, base, tool, "--test-owner-tool", tool,
                                         "--write-receipt", path / f"bad{index}")
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertIn("UNQUALIFIED", refused.stderr)
                    self.assertFalse((path / f"bad{index}").exists())

    def native_ambiguous_test_loader_is_not_authority(self):
        tool = Path(os.environ["P11_MOVE_FORWARD_TEST_OWNER"])
        for alternative in (
            'include!(r"probe.rs");',
            r'include!("\x70robe.rs");',
            r'#[path = "\x70robe.rs"] mod another;',
            r'macro_rules! hidden { () => { include!("\x70robe.rs"); } }',
        ):
            with self.subTest(alternative=alternative), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self.git(root, "init", "-qb", "work")
                self.git(root, "config", "user.name", "test")
                self.git(root, "config", "user.email", "test@example.invalid")
                self.git(root, "config", "commit.gpgsign", "false")
                (root / "src").mkdir()
                (root / "Cargo.toml").write_text('[package]\nname = "owner-alias"\nversion = "1.0.0"\n')
                (root / "src/lib.rs").write_text("#[cfg(test)]\nmod probe;\n" + alternative + "\n")
                self.git(root, "add", ".")
                base = self.commit(root, "src/probe.rs", "fn same() -> u8 { 1 }\n")
                head = self.commit(root, "src/probe.rs", "fn same() -> u8 { 2 }\n")
                actual = subprocess.run([str(tool), "--base", base, "--head", head, "--json"],
                                        capture_output=True, text=True, cwd=root)
                self.assertEqual(actual.returncode, 1, actual.stderr)
                result = json.loads(actual.stdout)
                self.assertFalse(result["report"]["move_only"])
                self.assertIsNone(result["test_owner"])
                receipt = root / "no-proof.json"
                self.assertFalse(receipt.exists())
                refused = self.audit(root, base, tool, "--test-owner-tool", tool, "--write-receipt", receipt)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("UNQUALIFIED", refused.stderr)
                self.assertFalse(receipt.exists())

    if os.environ.get("P11_MOVE_FORWARD_TEST_OWNER"):
        test_native_test_only_routing = native_test_only_routing
        test_native_ambiguous_test_loader_is_not_authority = native_ambiguous_test_loader_is_not_authority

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


if __name__ == "__main__":
    unittest.main()
