#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Unit tests for the checker's type-strict equality helper.

exact_equal must accept exactly the JSON-identical pairs and refuse
every numeric-tower confusion (True vs 1, 1.0 vs 1, True vs 1.0).
Table-driven: (first, second, expected, label).
"""

import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.dont_write_bytecode = True
from _loader import load_path

CHECKER = load_path(ROOT / "scripts" / "check-capture-evidence.py")
exact_equal = CHECKER.exact_equal


class I(int):
    pass


CASES = [
    # Scalars: type and value must both match.
    (1, 1, True, "int equal"),
    (1, 2, False, "int differ"),
    (True, True, True, "bool equal"),
    (True, False, False, "bool differ"),
    (True, 1, False, "bool is never int"),
    (False, 0, False, "bool is never int zero"),
    (1, True, False, "int is never bool (mirrored)"),
    (1.0, 1.0, True, "float equal"),
    (1.0, 1, False, "float is never int"),
    (1, 1.0, False, "int is never float (mirrored)"),
    (True, 1.0, False, "bool is never float"),
    (float("nan"), float("nan"), False, "NaN unequal (fail closed)"),
    (float("inf"), float("inf"), True, "inf equal"),
    ("a", "a", True, "str equal"),
    ("a", "b", False, "str differ"),
    ("1", 1, False, "str is never int"),
    (None, None, True, "none equal"),
    (None, 0, False, "none is never int"),
    (None, False, False, "none is never bool"),
    (I(1), 1, False, "int subclass is not int"),
    (I(1), I(1), True, "same subclass equal"),
    # Lists and tuples: ordered, same sequence type.
    ([1, 2], [1, 2], True, "list equal"),
    ([1, 2], [2, 1], False, "list order matters"),
    ([1], [1, 2], False, "list length matters"),
    ([True], [1], False, "list element bool/int collision"),
    ([1.0], [1], False, "list element float/int collision"),
    ([[True]], [[1]], False, "nested list collision"),
    ((1, 2), (1, 2), True, "tuple equal"),
    ([1, 2], (1, 2), False, "list never equals tuple"),
    ([], [], True, "empty lists equal"),
    # Mappings: exact key set plus recursive values, no zero tolerance.
    ({"a": 1}, {"a": 1}, True, "dict equal"),
    ({"a": 1}, {"a": 1, "b": 0}, False, "dict key sets differ"),
    ({"a": True}, {"a": 1}, False, "dict value bool/int collision"),
    ({"a": 1.0}, {"a": 1}, False, "dict value float/int collision"),
    ({"a": {"b": [True]}}, {"a": {"b": [1]}}, False, "deep buried collision"),
    (Counter({"a": 1}), {"a": 1}, True, "counter equals dict content"),
    (Counter({"a": 1}), {"a": 1, "b": 0}, False, "counter-vs-dict exact keys (F7)"),
    (Counter({"a": 1}), {"a": 1, "b": 1}, False, "counter extra nonzero key"),
    (Counter({"a": 1}), Counter({"a": 1}), True, "counter equal"),
    (Counter({"a": 1}), Counter({"a": 1, "b": 0}), True, "counter-vs-counter zero-tolerance"),
    (Counter({("k", True): 1}), Counter({("k", 1): 1}), False, "counter key bool/int collision"),
    (Counter({"a": True}), Counter({"a": 1}), False, "counter count bool/int collision"),
    (Counter({"a": 1.0}), Counter({"a": 1}), False, "counter count float/int collision"),
    ({"a": 1}, {"a": 1, "b": 0}, False, "plain dicts keep exact keys"),
    ({}, {}, True, "empty dicts equal"),
    ({"a": 1}, [("a", 1)], False, "dict never equals list"),
    # Sets: exact membership.
    ({"a"}, {"a"}, True, "str set equal"),
    ({True}, {1}, False, "set bool/int collision"),
    ({1.0}, {1}, False, "set float/int collision"),
    ({1, 2}, {1}, False, "set size differs"),
    (frozenset({1}), {1}, True, "frozenset equals set content"),
    ({1}, [1], False, "set never equals list"),
    # Cross-kind.
    ({"a": 1}, [("a", 1)], False, "dict never equals list of pairs"),
    (0, False, False, "zero is never False (mirrored)"),
]


class ExactEqualTests(unittest.TestCase):
    def test_table(self):
        for first, second, expected, label in CASES:
            with self.subTest(label=label):
                self.assertEqual(exact_equal(first, second), expected)
                self.assertEqual(exact_equal(second, first), expected)


if __name__ == "__main__":
    unittest.main()
