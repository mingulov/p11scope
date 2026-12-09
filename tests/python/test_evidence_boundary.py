#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Typed evidence boundary: matrix, mutation sweep, and coverage pins.

The boundary (EVIDENCE_SCHEMA + require_typed_* in
scripts/check-capture-evidence.py) is the single strict recursive
schema every lane entry enforces first. This suite proves, fast and
without the sweep:
- every generated matrix case refuses under the committed schema;
- every case accepts under its minimal loosening (mutation sweep:
  each schema check removed -> some test fails);
- scalar-kind semantics pinned by an independent hand-written table;
- every exact_keys static set in the checker is covered by a schema
  object (fail-closed on drift), every counter ruled u64, and the
  committed schema uses no "any" escape.
"""

import ast
import copy
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts" / "check-capture-evidence.py"


def load_checker():
    spec = importlib.util.spec_from_file_location(
        "check_capture_evidence_boundary", CHECKER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = load_checker()

# Hand-written scalar semantics: (kind, value, must_accept). Independent
# of the generator (which filters by running the validator); a mismatch
# here means the validator itself is wrong.
SCALAR_CASES = [
    ("int", 7, True), ("int", -3, True),
    ("int", True, False), ("int", 1.0, False), ("int", "x", False),
    ("int", None, False),
    ("u64", 0, True), ("u64", 7, True), ("u64", (1 << 64) - 1, True),
    ("u64", True, False), ("u64", -1, False), ("u64", 1 << 64, False),
    ("u64", 1.0, False), ("u64", "x", False), ("u64", None, False),
    ("bool", True, True), ("bool", False, True),
    ("bool", 1, False), ("bool", 0, False), ("bool", "x", False),
    ("bool", None, False),
    ("str", "", True), ("str", "x", True),
    ("str", 1, False), ("str", True, False), ("str", None, False),
    ("null", None, True),
    ("null", 0, False), ("null", False, False), ("null", "x", False),
    ("null", [], False), ("null", {}, False),
]

# exact_keys sites with dynamic key sets (key set computed, not a set
# literal or *_KEYS constant). The AST coverage test skips exactly
# these (fail-closed: a new dynamic site fails until justified here).
DYNAMIC_KEY_SITES = {
    # Bracket keys chosen by detail flag; both sets schema-covered.
    "exact_selected_detail_bracket",
    # Row keys chosen by mode; base + conditional keys schema-covered.
    "exact_selected_detail_row",
}

# exact_keys sites in self-test-only helpers (shapes never carried by
# evidence documents). Skipped by the coverage test exactly (fail-closed
# likewise).
SELFTEST_ONLY_KEY_SITES = {
    # Helper derivation check; roles never ride evidence docs.
    "exact_role_counts",
}


class BoundaryMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = list(CHECKER.boundary_matrix_cases())

    def test_matrix_nonempty(self):
        self.assertGreater(len(self.cases), 1000,
                           "matrix collapsed; generator broken")

    def test_matrix_all_refuse(self):
        for label, objname, mutate, _loosen in self.cases:
            with self.subTest(label=label):
                bad = CHECKER.boundary_example(
                    ("obj", objname), CHECKER.EVIDENCE_SCHEMA)
                mutate(bad)
                with self.assertRaises(AssertionError, msg=label):
                    CHECKER._boundary_object(
                        bad, CHECKER.EVIDENCE_SCHEMA[objname], objname,
                        CHECKER.EVIDENCE_SCHEMA)

    def test_per_rule_coverage(self):
        import re

        by_rule = {}
        for label, _obj, _mut, _loosen in self.cases:
            if label.endswith(" EXTRA-KEY"):
                continue
            match = re.match(r"^(\w+)\.([^=\[ ]+)", label)
            assert match, label
            rule = f"{match.group(1)}.{match.group(2)}"
            by_rule.setdefault(rule, 0)
            by_rule[rule] += 1
        uncovered = []
        for objname, spec in CHECKER.EVIDENCE_SCHEMA.items():
            if objname == "evidence_types" or not isinstance(spec, tuple):
                continue
            required, optional = spec
            for key in set(required) | set(optional):
                if f"{objname}.{key}" not in by_rule:
                    uncovered.append(f"{objname}.{key}")
        self.assertEqual(uncovered, [],
                         f"schema rules without a matrix case: {uncovered}")

    def test_no_any_in_committed_schema(self):
        def walk(rule, path):
            if isinstance(rule, str):
                self.assertNotEqual(rule, "any", f"{path} uses 'any'")
                return
            kind, payload = rule
            if kind in ("list", "strmap"):
                walk(payload, f"{path}[]")
            elif kind == "tuple":
                for i, sub in enumerate(payload):
                    walk(sub, f"{path}[{i}]")
            elif kind == "oneof":
                for i, sub in enumerate(payload):
                    walk(sub, f"{path}|{i}")
            elif kind == "obj":
                pass  # objects covered by their own entries

        for objname, spec in CHECKER.EVIDENCE_SCHEMA.items():
            if objname == "evidence_types" or not isinstance(spec, tuple):
                continue
            required, optional = spec
            for key in set(required) | set(optional):
                rules = required if key in required else optional
                walk(rules[key], f"{objname}.{key}")
        for key, rule in CHECKER.EVIDENCE_SCHEMA["evidence_types"].items():
            walk(rule, f"evidence_types.{key}")

    def test_extra_key_name_reserved(self):
        for objname, spec in CHECKER.EVIDENCE_SCHEMA.items():
            if objname == "evidence_types" or not isinstance(spec, tuple):
                continue
            required, optional = spec
            self.assertNotIn("zz_boundary_extra", set(required) | set(optional),
                             f"{objname} uses the reserved extra-key name")


class BoundaryMutationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = list(CHECKER.boundary_matrix_cases())

    def test_each_loosening_accepts(self):
        for label, objname, mutate, loosen in self.cases:
            with self.subTest(label=label):
                mutant = copy.deepcopy(CHECKER.EVIDENCE_SCHEMA)
                loosen(mutant)
                base = CHECKER.boundary_example(
                    ("obj", objname), CHECKER.EVIDENCE_SCHEMA)
                bad = copy.deepcopy(base)
                mutate(bad)
                try:
                    CHECKER._boundary_object(bad, mutant[objname], objname,
                                             mutant)
                except AssertionError as error:
                    self.fail(f"loosened mutant still refuses {label}: {error}")


class BoundaryScalarTests(unittest.TestCase):
    def test_scalar_kinds(self):
        for kind, value, want in SCALAR_CASES:
            with self.subTest(kind=kind, value=value):
                self.assertEqual(
                    CHECKER._boundary_scalar_ok(value, kind), want,
                    f"scalar {kind} on {value!r}")


class BoundaryCoverageTests(unittest.TestCase):
    def test_counters_ruled_u64(self):
        required, optional = CHECKER.EVIDENCE_SCHEMA["evidence"]
        for name in CHECKER.COUNTERS:
            with self.subTest(counter=name):
                rules = required if name in required else optional
                self.assertIn(name, rules)
                self.assertEqual(rules[name], "u64")
        # Historical counters are universal-required; the rest are
        # lane-conditional (absent in retained docs) but still u64.
        for name in CHECKER.HISTORICAL_COUNTERS:
            with self.subTest(counter=name):
                self.assertIn(name, required)

    def test_exact_keys_sets_covered(self):
        source = CHECKER_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        funcs = {n.name: n for n in tree.body
                 if isinstance(n, ast.FunctionDef)}

        def owner(lineno):
            for name, node in funcs.items():
                if node.lineno <= lineno <= node.end_lineno:
                    return name
            return "?"

        objects = {
            name: set(spec[0]) | set(spec[1])
            for name, spec in CHECKER.EVIDENCE_SCHEMA.items()
            if name != "evidence_types" and isinstance(spec, tuple)
        }
        key_consts = {
            name for name in dir(CHECKER)
            if "KEY" in name and name.isupper()
            and isinstance(getattr(CHECKER, name), (set, frozenset, tuple, list))
        }
        uncovered = []
        skipped_dynamic = set()
        skipped_selftest = set()
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "exact_keys"):
                continue
            if len(node.args) < 2:
                continue
            func = owner(node.lineno)
            if func in SELFTEST_ONLY_KEY_SITES:
                skipped_selftest.add(func)
                continue
            arg = node.args[1]
            if isinstance(arg, (ast.Set, ast.List, ast.Tuple)):
                try:
                    keys = {ast.literal_eval(elt) for elt in arg.elts}
                except (ValueError, SyntaxError):
                    skipped_dynamic.add(func)
                    continue
            elif isinstance(arg, ast.Name) and arg.id in key_consts:
                continue  # pinned constant; checked structurally below
            else:
                skipped_dynamic.add(func)
                continue
            if not any(keys <= keyset for keyset in objects.values()):
                uncovered.append(f"{func}:{node.lineno} {sorted(keys)}")
        self.assertEqual(
            uncovered, [],
            f"exact_keys sites without schema coverage: {uncovered}")
        self.assertEqual(
            skipped_dynamic, DYNAMIC_KEY_SITES,
            f"dynamic exact_keys sites changed: {sorted(skipped_dynamic)}")
        self.assertEqual(
            skipped_selftest, SELFTEST_ONLY_KEY_SITES,
            f"self-test-only exact_keys sites changed: "
            f"{sorted(skipped_selftest)}")

    def test_key_constants_covered(self):
        objects = {
            name: set(spec[0]) | set(spec[1])
            for name, spec in CHECKER.EVIDENCE_SCHEMA.items()
            if name != "evidence_types" and isinstance(spec, tuple)
        }
        uncovered = []
        for name in sorted(dir(CHECKER)):
            if "KEY" not in name or not name.isupper():
                continue
            value = getattr(CHECKER, name)
            if not isinstance(value, (set, frozenset, tuple, list)):
                continue
            keys = set(value)
            if not keys or not all(isinstance(k, str) for k in keys):
                continue
            if not any(keys <= keyset for keyset in objects.values()):
                uncovered.append(f"{name} ({len(keys)} keys)")
        self.assertEqual(
            uncovered, [],
            f"key constants without schema coverage: {uncovered}")

    def test_evidence_types_match_evidence_object(self):
        required, optional = CHECKER.EVIDENCE_SCHEMA["evidence"]
        table = CHECKER.EVIDENCE_SCHEMA["evidence_types"]
        self.assertEqual(set(required) | set(optional), set(table))
        for key in table:
            rules = required if key in required else optional
            self.assertEqual(rules[key], table[key])


if __name__ == "__main__":
    unittest.main()
