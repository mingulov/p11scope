#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Pin the guard-removal sweep corpus against silent class omissions.

The sweep (test_guard_removal_sweep.py) runs each guard-removal mutant
against the checker self-test plus CANARY_TEST_CLASSES from
test_canary_evidence.py. That list is hand-maintained, so a new
checker-touching class (like PinOmissionNotesCanaryTests) can land
without joining the corpus — and mutants it would kill stay falsely
green behind disposition rows. This suite fails fast (static, no
mutants) when any TestCase in test_canary_evidence.py that touches
the capture checker is absent from CANARY_TEST_CLASSES, or when the
list names a class that no longer exists.
"""

import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CANARY_FILE = ROOT / "tests" / "python" / "test_canary_evidence.py"

sys.path.insert(0, str(ROOT / "tests" / "python"))
sys.dont_write_bytecode = True
import test_guard_removal_sweep as sweep

# How a canary test reaches the capture checker (the script the sweep
# mutates): direct lane validation, an explicit checker handle, or the
# helper returning (capture module, document). load_subject is
# deliberately NOT a trigger: it loads check-canary-evidence.py, a
# different script the sweep never mutates.
CHECKER_TOUCHING_SYMBOLS = frozenset({
    "validate_canary",
    "load_capture_checker",
    "owned_metrics_document",
})


def is_test_case(node):
    """A class deriving from unittest.TestCase (by attribute or name)."""
    if not isinstance(node, ast.ClassDef):
        return False
    for base in node.bases:
        if isinstance(base, ast.Attribute) and base.attr == "TestCase":
            return True
        if isinstance(base, ast.Name) and base.id == "TestCase":
            return True
    return False


def referenced_symbols(class_node):
    """Bare and attribute names used anywhere inside the class."""
    names = set()
    for node in ast.walk(class_node):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def checker_touching_classes():
    """TestCase classes in the canary file that touch the capture checker."""
    tree = ast.parse(CANARY_FILE.read_text(encoding="utf-8"))
    touching, all_cases = set(), set()
    for node in tree.body:
        if not is_test_case(node):
            continue
        all_cases.add(node.name)
        if referenced_symbols(node) & CHECKER_TOUCHING_SYMBOLS:
            touching.add(node.name)
    return touching, all_cases


class GuardSweepCorpusTests(unittest.TestCase):
    def test_corpus_covers_every_checker_touching_class(self):
        touching, all_cases = checker_touching_classes()
        listed = set(sweep.CANARY_TEST_CLASSES)
        self.assertTrue(
            touching,
            "no checker-touching class found: the trigger symbols are stale",
        )
        missing = sorted(touching - listed)
        self.assertEqual(
            missing, [],
            f"checker-touching canary classes missing from "
            f"CANARY_TEST_CLASSES (add them, rerun the sweep, drop "
            f"newly-killed rows): {missing}",
        )

    def test_corpus_names_no_missing_class(self):
        _, all_cases = checker_touching_classes()
        listed = set(sweep.CANARY_TEST_CLASSES)
        stale = sorted(listed - all_cases)
        self.assertEqual(
            stale, [],
            f"CANARY_TEST_CLASSES names classes absent from "
            f"test_canary_evidence.py (typo or stale entry): {stale}",
        )


if __name__ == "__main__":
    unittest.main()
