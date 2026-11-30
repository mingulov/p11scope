#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Central gate-count validators refuse every malformed shape.

Every gate judge that scores a run selection or reads a suppression
counter uses scripts/ci/gate_counts.py instead of hand-rolled checks.
"""
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ci"))
import gate_counts  # noqa: E402


class GateCountsTests(unittest.TestCase):
    def test_nonnegative_int_accepts_zero_and_positives(self):
        self.assertTrue(gate_counts.is_nonnegative_int(0))
        self.assertTrue(gate_counts.is_nonnegative_int(7))
        self.assertTrue(gate_counts.is_nonnegative_int(2**63))

    def test_nonnegative_int_refuses_negatives(self):
        self.assertFalse(gate_counts.is_nonnegative_int(-1))
        self.assertFalse(gate_counts.is_nonnegative_int(-9223372036854775808))

    def test_nonnegative_int_refuses_inexact_types(self):
        for bad in (True, False, 0.0, 3.0, "0", "7", None, [], {}, (1,)):
            self.assertFalse(gate_counts.is_nonnegative_int(bad), repr(bad))

    def test_selection_accepts_populated(self):
        self.assertTrue(gate_counts.valid_selection(3, ["a", "b", "c"]))
        self.assertTrue(gate_counts.valid_selection(1, ["a"]))
        self.assertTrue(gate_counts.valid_selection("50", ["a"]))
        self.assertTrue(gate_counts.valid_selection("007", ["a"] * 7))

    def test_selection_refuses_zero_and_empty(self):
        self.assertFalse(gate_counts.valid_selection(0, []))
        self.assertFalse(gate_counts.valid_selection(0, ["a"]))
        self.assertFalse(gate_counts.valid_selection(3, []))
        self.assertFalse(gate_counts.valid_selection("0", []))
        self.assertFalse(gate_counts.valid_selection("00", []))

    def test_selection_refuses_malformed_totals(self):
        for bad in (None, True, False, 3.0, "", " 3", "3 ", "+3",
                    "-1", "3.0", "abc", "\u00b2", [], {}):
            self.assertFalse(gate_counts.valid_selection(bad, ["a"]), repr(bad))

    def test_selection_refuses_unsized_evidence(self):
        self.assertFalse(gate_counts.valid_selection(3, None))
        self.assertFalse(gate_counts.valid_selection(3, 5))


if __name__ == "__main__":
    unittest.main()
