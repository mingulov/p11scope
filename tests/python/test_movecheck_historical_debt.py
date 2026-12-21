#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The exact historical exception is narrower than a passing count."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[2]
gate = runpy.run_path(str(ROOT / "scripts/ci/movecheck-historical-debt.py"))
load_epoch = gate["load_epoch"]
match = gate["match"]
finish = gate["finish"]
checked_snapshot = gate["checked_snapshot"]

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


class CheckedSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.base, self.end = "6636e88e0f815f60701309df230a7efe15293210", "7c26b49bdd7ac7abb3da7af8f16fae8531e2e371"
        debt_path = ROOT / "architecture/movecheck-historical-debt.json"
        debt_data = debt_path.read_bytes()
        self.rows = load_epoch(debt_data, sha(debt_data), self.base, self.end)
        self.snapshot_path = ROOT / "architecture/movecheck-historical-snapshot.json"
        self.data = self.snapshot_path.read_bytes()
        self.pin = sha(self.data)
        self.doc = json.loads(self.data)
        # The lane comes from live Git, not from the snapshot under test.
        self.lane = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-list", "--reverse",
             f"{self.base}..{self.end}"], text=True).splitlines()
        self.pins = (self.doc["tool_tree"], self.doc["release_rust"],
                     self.doc["working_refusals_sha256"],
                     self.doc["working_nonmoves_sha256"])

    def resign(self, doc):
        data = json.dumps(doc).encode()
        return data, sha(data)

    def check(self, data=None, pin=None, lane=None, rows=None, pins=None):
        return checked_snapshot(
            self.data if data is None else data,
            self.pin if pin is None else pin,
            self.lane if lane is None else lane,
            self.rows if rows is None else rows,
            *(self.pins if pins is None else pins))

    def test_exact_snapshot_reuses(self):
        self.assertTrue(self.check())

    def test_wrong_pin_or_truncation_is_refused(self):
        with self.assertRaises(ValueError):
            self.check(pin="0" * 64)
        with self.assertRaises(ValueError):
            self.check(data=self.data[:-1])
        cut = self.data[:len(self.data) // 2]
        with self.assertRaises(ValueError):
            self.check(data=cut, pin=sha(cut))

    def test_reordered_missing_or_extra_pairs_are_refused(self):
        keys = list(self.doc["results"])
        reordered = {key: self.doc["results"][key] for key in reversed(keys)}
        data, pin = self.resign({**self.doc, "results": reordered})
        with self.assertRaises(ValueError):
            self.check(data=data, pin=pin)
        missing = dict(self.doc["results"])
        missing.pop(keys[0])
        data, pin = self.resign({**self.doc, "results": missing})
        with self.assertRaises(ValueError):
            self.check(data=data, pin=pin)
        extra = dict(self.doc["results"])
        extra["f" * 40] = "no-rust"
        data, pin = self.resign({**self.doc, "results": extra})
        with self.assertRaises(ValueError):
            self.check(data=data, pin=pin)

    def test_changed_tool_toolchain_or_list_pins_fall_back(self):
        for index, changed in enumerate(
                ("0" * 40, "0.0.0", "0" * 64, "1" * 64)):
            with self.subTest(index=index):
                pins = self.pins[:index] + (changed,) + self.pins[index+1:]
                self.assertFalse(self.check(pins=pins))

    def test_wrong_state_or_schema_is_refused(self):
        plain = next(key for key, state in self.doc["results"].items()
                     if state == "no-rust")
        bad = dict(self.doc["results"])
        bad[plain] = "skipped"
        data, pin = self.resign({**self.doc, "results": bad})
        with self.assertRaises(ValueError):
            self.check(data=data, pin=pin)
        data, pin = self.resign({**self.doc, "schema": 2})
        with self.assertRaises(ValueError):
            self.check(data=data, pin=pin)
        slim = dict(self.doc)
        del slim["results"]
        data, pin = self.resign(slim)
        with self.assertRaises(ValueError):
            self.check(data=data, pin=pin)

    def test_debt_subset_must_match_the_epoch_exactly(self):
        debt = next(key for key, state in self.doc["results"].items()
                    if state == "accepted-debt")
        plain = next(key for key, state in self.doc["results"].items()
                     if state == "no-rust")
        for key, state in ((debt, "verified"), (plain, "accepted-debt")):
            with self.subTest(key=key, state=state):
                bad = dict(self.doc["results"])
                bad[key] = state
                data, pin = self.resign({**self.doc, "results": bad})
                with self.assertRaises(ValueError):
                    self.check(data=data, pin=pin)
        short = dict(self.rows)
        short.pop(debt)
        with self.assertRaises(ValueError):
            self.check(rows=short)

    def test_lane_must_match_the_live_git_order(self):
        swapped = list(self.lane)
        swapped[0], swapped[1] = swapped[1], swapped[0]
        with self.assertRaises(ValueError):
            self.check(lane=swapped)
        with self.assertRaises(ValueError):
            self.check(lane=self.lane[:-1])

    def snapshot_cli(self, path, snapshot, pin, lane_text, tool_tree):
        lane = path / "lane"
        lane.write_text(lane_text, encoding="utf-8")
        snap = path / "snapshot.json"
        snap.write_bytes(snapshot)
        return subprocess.run(
            [sys.executable, "-I",
             str(ROOT / "scripts/ci/movecheck-historical-debt.py"),
             "snapshot", str(ROOT / "architecture/movecheck-historical-debt.json"),
             sha((ROOT / "architecture/movecheck-historical-debt.json").read_bytes()),
             self.base, self.end, str(snap), pin, str(lane), tool_tree,
             *self.pins[1:]],
            capture_output=True, text=True)

    def test_snapshot_cli_reuses_falls_back_or_fails_closed(self):
        tool_tree = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse",
             "HEAD:crates/devtools/movecheck"], text=True).strip()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            lane_text = "".join(commit + "\n" for commit in self.lane)
            good = self.snapshot_cli(path, self.data, self.pin, lane_text,
                                     tool_tree)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertIn("receipt reused", good.stdout)
            flipped = bytearray(self.data)
            flipped[len(flipped) // 2] ^= 0x01
            tampered = self.snapshot_cli(path, bytes(flipped),
                                         self.pin, lane_text, tool_tree)
            self.assertNotIn(tampered.returncode, (0, 3), tampered.stdout)
            fallback = self.snapshot_cli(path, self.data, self.pin, lane_text,
                                         "0" * 40)
            self.assertEqual(fallback.returncode, 3, fallback.stdout)
            resolved = next(key for key, state in self.doc["results"].items()
                            if state == "resolved")
            bad = dict(self.doc["results"])
            bad[resolved] = "verified"
            data, pin = self.resign({**self.doc, "results": bad})
            rerouted = self.snapshot_cli(path, data, pin, lane_text, tool_tree)
            self.assertNotIn(rerouted.returncode, (0, 3), rerouted.stdout)


if __name__ == "__main__":
    unittest.main()
