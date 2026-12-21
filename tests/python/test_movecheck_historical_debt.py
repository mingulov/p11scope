#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The exact historical exception is narrower than a passing count."""
import hashlib
import unittest

from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[2]
gate = runpy.run_path(str(ROOT / "scripts/ci/movecheck-historical-debt.py"))
load_epoch = gate["load_epoch"]
match = gate["match"]
finish = gate["finish"]

def sha(data):
    return hashlib.sha256(data).hexdigest()

def move_only(head):
    return (f"movecheck: {head}^..{head}\nfiles: 1\n  modified fixture.rs\n"
            "items: base 1 head 1\nmoved: 0\nallowed: 0\nrenamed tests: 0\n"
            "violations: 0\nverdict: MOVE-ONLY\n").encode()

class HistoricalDebtTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / "architecture/movecheck-historical-debt.json"
        data = path.read_bytes()
        self.base, self.end = "6636e88e0f815f60701309df230a7efe15293210", "7c26b49bdd7ac7abb3da7af8f16fae8531e2e371"
        self.rows = load_epoch(data, sha(data), self.base, self.end)
        self.row = self.rows["3a10883e88f52d78eb1d1ee50bbcf1d5a08e47fe"]
        self.resolved = self.rows["c13fcf88281de6ff1ffc88d2e33fe6a8278c3eca"]
        self.log = (self.row["evidence_summary"] + "\n").encode()

    def test_exact_refusal_is_debt_and_resolved_must_still_pass(self):
        self.assertEqual(match(self.row, self.row["parent"], self.row["commit"], 2, self.log),
                         "accepted-debt")
        self.assertEqual(match(self.resolved, self.resolved["parent"], self.resolved["commit"],
                               0, move_only(self.resolved["commit"])), "resolved")

    def test_equal_count_substitution_wrong_pair_or_reason_fails(self):
        for parent, commit, log in (
            (self.resolved["parent"], self.row["commit"], self.log),
            (self.row["parent"], self.resolved["commit"], self.log),
            (self.row["parent"], self.row["commit"], self.log.replace(b":415", b":416")),
        ):
            with self.subTest(parent=parent, commit=commit), self.assertRaises(ValueError):
                match(self.row, parent, commit, 2, log)

    def test_missing_truncated_expanded_or_failed_process_fail(self):
        for status, log in ((2, b""), (2, self.log[:-1]), (2, self.log+b"another refusal\n"),
                            (124, self.log), (0, b"verdict: MOVE-ONLY\n")):
            with self.subTest(status=status, log=log), self.assertRaises(ValueError):
                match(self.row, self.row["parent"], self.row["commit"], status, log)
        for log in (move_only(self.resolved["commit"])[:-1], b"verdict: MOVE-ONLY\n",
                    move_only(self.row["commit"]),
                    move_only(self.resolved["commit"]).replace(b"files: 1", b"files: 2")):
            with self.assertRaises(ValueError):
                match(self.resolved, self.resolved["parent"], self.resolved["commit"], 0, log)

    def test_resolved_cannot_reappear_under_an_old_refusal(self):
        with self.assertRaises(ValueError):
            match(self.resolved, self.resolved["parent"], self.resolved["commit"], 2, self.log)

    def test_completion_requires_exact_unique_rows_and_resolved_states(self):
        valid = [(key, entry["state"]) for key, entry in self.rows.items()]
        finish(self.rows, valid)
        for bad in (valid[:-1], valid[:-1]+[valid[0]], valid[:-1]+[("f"*40, valid[-1][1])],
                    [(key, "skipped") if key==self.row["commit"] else (key,state) for key,state in valid],
                    [(key, "accepted-debt") if key==self.resolved["commit"] else (key,state) for key,state in valid]):
            with self.assertRaises(ValueError):
                finish(self.rows, bad)


if __name__ == "__main__":
    unittest.main()
