#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Product-schema boundary: source, semantics, overlays, forms, wiring.

The boundary (require_typed_entry in scripts/check-capture-evidence.py)
enforces the product's own docs/schema/observed-profile-v3.schema.json
through the shared scripts/json_schema.py engine, plus small named
overlays for the fields the checker relies on that the schema leaves
open. This suite proves, fast and without the sweep:

- the boundary loads the committed product schema file (single source
  of truth; no hand-written parallel schema, no minimal mode);
- the wired engine's keyword semantics, pinned by an independent
  hand-written table (bool is never int, float is never int);
- every overlay field accepts its valid shapes and refuses its
  confusions (per-field killing negatives);
- the three forms (v3, retained-historical, terminal-trace) route and
  refuse correctly, and cross-form documents fail;
- every committed real capture passes, and per-field mutations fail
  (real-producer compatibility, the killing test for over-strictness
  and blanket relaxation alike);
- every lane entry calls the boundary first (AST pin), every leaf
  entry's call flips a refusal to an accept when removed, and
  neutering the boundary breaks the checker self-test (wiring);
- a mutation sweep: neutering each overlay, form, allow-list and
  dispatch arm flips its tests (each new check is load-bearing).
"""

import ast
import contextlib
import copy
import importlib.util
import inspect
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts" / "check-capture-evidence.py"
SCHEMA_PATH = ROOT / "docs" / "schema" / "observed-profile-v3.schema.json"

sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests" / "python"))
import json_schema  # noqa: E402


def load_checker(name="check_capture_evidence_boundary"):
    spec = importlib.util.spec_from_file_location(name, CHECKER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = load_checker()


def profile_doc():
    return CHECKER.document_fixture(
        CHECKER.evidence_fixture({}), schema=CHECKER.PROFILE_SCHEMA,
        mode="profile", privacy="allowlisted")


def metrics_doc():
    return CHECKER.document_fixture(
        CHECKER.evidence_fixture({}), schema=CHECKER.METRICS_SCHEMA,
        mode="metrics", privacy="aggregate-only")


def historical_doc():
    return CHECKER.document_fixture(
        CHECKER.evidence_fixture({}), schema=CHECKER.HISTORICAL_METRICS_SCHEMA,
        mode="metrics", privacy="aggregate-only")


def terminal_evidence():
    evidence = copy.deepcopy(profile_doc()["evidence"])
    evidence.update(
        privacy_mode="allowlisted", capture_aborted=None, final_drain=False,
        counters_available=True, trace_truncated=False)
    return evidence


def full_row(**overrides):
    row = CHECKER.function_items([(["C_Sign"], 3)])[0]
    row.update(overrides)
    return row


def profile_with_row(**overrides):
    document = profile_doc()
    document["functions"] = [full_row(**overrides)]
    return document


@contextlib.contextmanager
def mutant_tables(module, **swaps):
    """The checker's overlay tables swapped for mutant ones (restored)."""
    saved = {name: getattr(module, name) for name in swaps}
    try:
        for name, value in swaps.items():
            setattr(module, name, value)
        module._BOUNDARY_VALIDATORS = None
        yield
    finally:
        for name, value in saved.items():
            setattr(module, name, value)
        module._BOUNDARY_VALIDATORS = None


class SchemaSourceTests(unittest.TestCase):
    def test_boundary_loads_the_committed_product_schema(self):
        self.assertEqual(
            CHECKER.product_schema_path(), SCHEMA_PATH,
            "the boundary must load the committed product schema file")
        committed = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        validators = CHECKER._boundary_setup()
        loaded = validators["v3"].store.documents[
            validators["v3"].root_key][0]
        # The v3 node is the committed schema plus the named additive
        # allowance (untyped here; the overlay validator types it).
        self.assertEqual(
            loaded["properties"]["evidence"]["properties"]["slot_sizing"],
            True)
        stripped = copy.deepcopy(loaded)
        del stripped["properties"]["evidence"]["properties"]["slot_sizing"]
        self.assertEqual(stripped, committed)

    def test_no_hand_written_parallel_schema(self):
        self.assertFalse(
            hasattr(CHECKER, "EVIDENCE_SCHEMA"),
            "the hand-written parallel schema must stay deleted")

    def test_no_minimal_mode(self):
        params = list(inspect.signature(
            CHECKER.require_typed_entry).parameters)
        self.assertEqual(params, ["document"],
                         "no minimal mode: optionality comes only from "
                         "the product schema")

    def test_engine_is_the_shared_repo_validator(self):
        self.assertTrue(
            sys.modules["json_schema"].__file__.endswith(
                "scripts/json_schema.py"),
            "the boundary must use the repo's shared engine")
        # Wired, not just imported: a bool-for-int dies at the boundary.
        bad = profile_doc()
        bad["evidence"]["slots"] = True
        with self.assertRaisesRegex(AssertionError, "evidence-boundary: "):
            CHECKER.require_typed_entry(bad)

    def test_open_sections_stay_open_and_evidence_stays_closed(self):
        # The product emits undeclared top-level and capture keys; the
        # boundary allows them exactly as the schema declares.
        document = profile_doc()
        document["zz_top_extra"] = {"nested": [1, True]}
        document["capture"]["start"] = "2026-01-01"
        document["capture"]["end"] = "2026-01-02"
        document["capture"]["kernel"] = "6.6.6"
        document["capture"]["caller"] = {
            "exe": None, "exe_unknown_reason": "gone"}
        CHECKER.require_typed_entry(document)
        closed = profile_doc()
        closed["evidence"]["zz_evidence_extra"] = 1
        with self.assertRaisesRegex(AssertionError, "evidence-boundary: "):
            CHECKER.require_typed_entry(closed)


# Independent engine semantics: (label, schema, value, must_accept).
# Hand-written against JSON Schema 2020-12, not generated from the
# product schema; a mismatch here means the wired engine is wrong.
SEMANTIC_CASES = [
    ("int-accept", {"type": "integer"}, 7, True),
    ("int-negative", {"type": "integer"}, -3, True),
    ("int-bool", {"type": "integer"}, True, False),
    ("int-float", {"type": "integer"}, 1.0, False),
    ("int-float-integral", {"type": "integer"}, 7.0, False),
    ("int-str", {"type": "integer"}, "7", False),
    ("int-null", {"type": "integer"}, None, False),
    ("bool-true", {"type": "boolean"}, True, True),
    ("bool-false", {"type": "boolean"}, False, True),
    ("bool-one", {"type": "boolean"}, 1, False),
    ("bool-zero", {"type": "boolean"}, 0, False),
    ("null", {"type": "null"}, None, True),
    ("null-zero", {"type": "null"}, 0, False),
    ("null-false", {"type": "null"}, False, False),
    ("str", {"type": "string"}, "", True),
    ("str-int", {"type": "string"}, 1, False),
    ("str-bool", {"type": "string"}, True, False),
    ("type-list", {"type": ["string", "null"]}, None, True),
    ("type-list-miss", {"type": ["string", "null"]}, 1, False),
    ("enum", {"enum": ["a", 1, None]}, 1, True),
    ("enum-bool-strict", {"enum": [1]}, True, False),
    ("enum-float-strict", {"enum": [1]}, 1.0, False),
    ("enum-miss", {"enum": ["a", 1, None]}, "b", False),
    ("const", {"const": "x"}, "x", True),
    ("const-bool-strict", {"const": 1}, True, False),
    ("required", {"type": "object", "required": ["a"]}, {"a": 1}, True),
    ("required-missing", {"type": "object", "required": ["a"]}, {}, False),
    ("properties", {"type": "object",
                    "properties": {"a": {"type": "integer"}}},
     {"a": 1}, True),
    ("properties-mistyped", {"type": "object",
                             "properties": {"a": {"type": "integer"}}},
     {"a": "x"}, False),
    ("closed", {"type": "object", "additionalProperties": False,
                "properties": {"a": True}}, {"a": 1}, True),
    ("closed-extra", {"type": "object", "additionalProperties": False,
                      "properties": {"a": True}}, {"a": 1, "b": 2}, False),
    ("open-extra", {"type": "object", "properties": {"a": True}},
     {"a": 1, "b": 2}, True),
    ("addl-schema", {"type": "object",
                     "additionalProperties": {"type": "integer"}},
     {"a": 1}, True),
    ("addl-schema-mistyped", {"type": "object",
                              "additionalProperties": {"type": "integer"}},
     {"a": "x"}, False),
    ("items", {"type": "array", "items": {"type": "integer"}}, [1, 2], True),
    ("items-bool", {"type": "array", "items": {"type": "integer"}},
     [1, True], False),
    ("min-items", {"type": "array", "minItems": 2}, [1], False),
    ("max-items", {"type": "array", "maxItems": 1}, [1, 2], False),
    ("minimum", {"type": "integer", "minimum": 0}, -1, False),
    ("maximum", {"type": "integer", "maximum": 5}, 6, False),
    ("min-length", {"type": "string", "minLength": 1}, "", False),
    ("pattern", {"type": "string", "pattern": "^[0-9a-f]{2}$"},
     "ab", True),
    ("pattern-miss", {"type": "string", "pattern": "^[0-9a-f]{2}$"},
     "ax", False),
    ("unique", {"type": "array", "uniqueItems": True}, [1, 2], True),
    ("unique-dup", {"type": "array", "uniqueItems": True}, [1, 1], False),
    ("unique-bool-int", {"type": "array", "uniqueItems": True},
     [1, True], True),
    ("oneof", {"oneOf": [{"type": "string"}, {"type": "integer"}]},
     "x", True),
    ("oneof-none", {"oneOf": [{"type": "string"}, {"type": "integer"}]},
     None, False),
    ("oneof-both", {"oneOf": [{"type": "integer"}, {"minimum": 0}]},
     3, False),
    ("anyof", {"anyOf": [{"type": "string"}, {"type": "integer"}]},
     "x", True),
    ("anyof-none", {"anyOf": [{"type": "string"}, {"type": "integer"}]},
     None, False),
    ("allof", {"allOf": [{"type": "integer"}, {"minimum": 0}]}, 3, True),
    ("allof-miss", {"allOf": [{"type": "integer"}, {"minimum": 0}]},
     -1, False),
    ("if-then", {"if": {"properties": {"a": {"const": 1}}},
                 "then": {"required": ["b"]}},
     {"a": 1, "b": 2}, True),
    ("if-then-miss", {"if": {"properties": {"a": {"const": 1}}},
                      "then": {"required": ["b"]}},
     {"a": 1}, False),
    ("if-else", {"if": {"properties": {"a": {"const": 1}}},
                 "else": {"required": ["b"]}},
     {"a": 2}, False),
    ("not", {"not": {"type": "string"}}, 1, True),
    ("not-hit", {"not": {"type": "string"}}, "x", False),
    ("dependent", {"dependentRequired": {"a": ["b"]}}, {"a": 1}, False),
    ("dependent-ok", {"dependentRequired": {"a": ["b"]}},
     {"a": 1, "b": 2}, True),
    ("dependent-absent", {"dependentRequired": {"a": ["b"]}}, {}, True),
    ("property-names", {"propertyNames": {"pattern": "^[0-9]+$"}},
     {"12": 1}, True),
    ("property-names-miss", {"propertyNames": {"pattern": "^[0-9]+$"}},
     {"x": 1}, False),
    ("ref", {"$defs": {"n": {"type": "integer"}},
             "$ref": "#/$defs/n"}, 4, True),
    ("ref-miss", {"$defs": {"n": {"type": "integer"}},
                  "$ref": "#/$defs/n"}, "x", False),
]


class ValidatorSemanticsTests(unittest.TestCase):
    def test_keyword_table(self):
        for label, schema, value, want in SEMANTIC_CASES:
            with self.subTest(label=label):
                validator = json_schema.Validator(schema, SCHEMA_PATH)
                errors = validator.validate(value)
                self.assertEqual(
                    not errors, want,
                    f"{label}: {value!r} errors {errors}")


IDENTITY = {"dev": [0, 35], "ino": 4242, "sha256": "a" * 64}


def _row_with(**overrides):
    document = profile_with_row()
    document["functions"][0].update(overrides)
    return document


def _row_missing(*keys):
    document = profile_with_row()
    for key in keys:
        del document["functions"][0][key]
    return document


def _module_with(**overrides):
    module = dict(IDENTITY)
    module.update(overrides)
    return _row_with(module=module)


def _module_missing(*keys):
    module = dict(IDENTITY)
    for key in keys:
        del module[key]
    return _row_with(module=module)


def _capture_module_with(**overrides):
    document = profile_doc()
    module = dict(document["capture"]["modules"][0])
    module.update(overrides)
    document["capture"]["modules"] = [module]
    return document


def _capture_module_missing(*keys):
    document = profile_doc()
    module = dict(document["capture"]["modules"][0])
    for key in keys:
        del module[key]
    document["capture"]["modules"] = [module]
    return document


def _discovery_row_with(**overrides):
    document = profile_doc()
    row = dict(document["evidence"]["discovery"][0])
    row.update(overrides)
    document["evidence"]["discovery"] = [row]
    return document


def _discovery_row_missing(*keys):
    document = profile_doc()
    row = dict(document["evidence"]["discovery"][0])
    for key in keys:
        del row[key]
    document["evidence"]["discovery"] = [row]
    return document


def _sized_live(**overrides):
    sizing = {"requested_slots": 64, "effective_slots": 64,
              "possible_cpus": 8, "mem_total_bytes": 1,
              "budget_bytes": 1, "stats_bytes": 1}
    sizing.update(overrides)
    document = profile_doc()
    document["evidence"]["slot_sizing"] = sizing
    return document


def _folded_terminal(**overrides):
    fold = {"folded_lines": 2, "folded_rows": 1}
    fold.update(overrides)
    evidence = terminal_evidence()
    evidence["caller_reasons_overflow"] = fold
    return evidence


# Overlay killing negatives: (overlay, label, bad-document builder).
# Every case refuses committed (OverlayTests) and flips to accept
# under its overlay's mutant (MutationTests) — each negative is the
# killing test for its overlay row.
OVERLAY_NEGATIVES = [
    ("function_row", "module-{}-owner",
     lambda: _row_with(module={})),
    ("function_row", "module-missing-dev",
     lambda: _module_missing("dev")),
    ("function_row", "module-missing-ino",
     lambda: _module_missing("ino")),
    ("function_row", "module-missing-sha256",
     lambda: _module_missing("sha256")),
    ("function_row", "module-dev-bool",
     lambda: _module_with(dev=[8, True])),
    ("function_row", "module-dev-float",
     lambda: _module_with(dev=[8, 35.0])),
    ("function_row", "module-dev-arity",
     lambda: _module_with(dev=[8])),
    ("function_row", "module-ino-bool",
     lambda: _module_with(ino=True)),
    ("function_row", "module-sha256-int",
     lambda: _module_with(sha256=7)),
    ("function_row", "module-extra-key",
     lambda: _module_with(path="/x")),
    ("function_row", "aliased-mistyped",
     lambda: _row_with(aliased="x")),
    ("function_row", "aliased-missing",
     lambda: _row_missing("aliased")),
    ("function_row", "module-missing",
     lambda: _row_missing("module")),
    ("function_row", "ambiguous-mistyped",
     lambda: _row_with(module_ambiguous="x")),
    ("function_row", "ambiguous-missing",
     lambda: _row_missing("module_ambiguous")),
    ("function_row", "unresolved-mistyped",
     lambda: _row_with(module_unresolved=[])),
    ("function_row", "unresolved-missing",
     lambda: _row_missing("module_unresolved")),
    ("function_row", "forwarding-mistyped",
     lambda: _row_with(forwarding_layer=1)),
    ("function_row", "forwarding-missing",
     lambda: _row_missing("forwarding_layer")),
    ("function_row", "calls-str",
     lambda: _row_with(calls="1")),
    ("function_row", "calls-bool",
     lambda: _row_with(calls=True)),
    ("function_row", "calls-missing",
     lambda: _row_missing("calls")),
    ("function_row", "errors-negative",
     lambda: _row_with(errors=-1)),
    ("function_row", "errors-missing",
     lambda: _row_missing("errors")),
    ("function_row", "pending-float",
     lambda: _row_with(pending_returns=1.0)),
    ("function_row", "pending-missing",
     lambda: _row_missing("pending_returns")),
    ("function_row", "in-flight-null",
     lambda: _row_with(in_flight=None)),
    ("function_row", "in-flight-missing",
     lambda: _row_missing("in_flight")),
    ("function_row", "latency-missing",
     lambda: _row_missing("latency_ns")),
    ("function_row", "rv-counts-str",
     lambda: _row_with(rv_counts={"0x1": "x"})),
    ("function_row", "rv-counts-bool",
     lambda: _row_with(rv_counts={"0x1": True})),
    ("function_row", "rv-counts-missing",
     lambda: _row_missing("rv_counts")),
    ("function_row", "rv-names-missing",
     lambda: _row_missing("rv_names")),
    ("capture_module", "path-int",
     lambda: _capture_module_with(path=123)),
    ("capture_module", "dev-bool",
     lambda: _capture_module_with(dev=[8, True])),
    ("capture_module", "dev-arity",
     lambda: _capture_module_with(dev=[8])),
    ("capture_module", "ino-str",
     lambda: _capture_module_with(ino="x")),
    ("capture_module", "sha256-int",
     lambda: _capture_module_with(sha256=7)),
    ("capture_module", "build-id-int",
     lambda: _capture_module_with(build_id=0)),
    ("capture_module", "missing-build-id",
     lambda: _capture_module_missing("build_id")),
    ("capture_module", "extra-key",
     lambda: _capture_module_with(note="x")),
    ("discovery_row", "dev-bool",
     lambda: _discovery_row_with(dev=[8, True])),
    ("discovery_row", "dev-float",
     lambda: _discovery_row_with(dev=[8, 35.0])),
    ("discovery_row", "missing-sha256",
     lambda: _discovery_row_missing("sha256")),
    ("discovery_row", "missing-path",
     lambda: _discovery_row_missing("path")),
    ("discovery_row", "build-id-bool",
     lambda: _discovery_row_with(build_id=False)),
    ("discovery_row", "missing-objects",
     lambda: _discovery_row_missing("objects")),
    ("discovery_row", "objects-not-list",
     lambda: _discovery_row_with(objects={})),
    ("discovery_row", "object-missing-ino",
     lambda: _discovery_row_with(
         objects=[{"dev": [0, 35], "sha256": None}])),
    ("discovery_row", "object-dev-bool",
     lambda: _discovery_row_with(
         objects=[{"dev": [0, True], "ino": 1, "sha256": None}])),
    ("slot_sizing", "stats-str",
     lambda: _sized_live(stats_bytes="x")),
    ("slot_sizing", "missing-requested",
     lambda: (lambda d: (d["evidence"]["slot_sizing"].pop(
         "requested_slots"), d)[1])(_sized_live())),
    ("slot_sizing", "requested-overflow",
     lambda: _sized_live(requested_slots=1 << 32)),
    ("slot_sizing", "cpus-zero",
     lambda: _sized_live(possible_cpus=0)),
    ("slot_sizing", "extra-key",
     lambda: _sized_live(note="trimmed")),
    ("caller_reasons_overflow", "folded-zero",
     lambda: _folded_terminal(folded_lines=0)),
    ("caller_reasons_overflow", "missing-rows",
     lambda: (lambda e: (e["caller_reasons_overflow"].pop(
         "folded_rows"), e)[1])(_folded_terminal())),
    ("caller_reasons_overflow", "rows-str",
     lambda: _folded_terminal(folded_rows="1")),
    ("caller_reasons_overflow", "extra-key",
     lambda: _folded_terminal(note=1)),
    ("trace", "missing-final-drain",
     lambda: (lambda e: (e.pop("final_drain"), e)[1])(
         terminal_evidence())),
    ("trace", "final-drain-str",
     lambda: (lambda e: (e.update(final_drain="x"), e)[1])(
         terminal_evidence())),
    ("trace", "privacy-mode-int",
     lambda: (lambda e: (e.update(privacy_mode=1), e)[1])(
         terminal_evidence())),
    ("trace", "capture-aborted-str",
     lambda: (lambda e: (e.update(capture_aborted="x"), e)[1])(
         terminal_evidence())),
    ("trace", "counters-null",
     lambda: (lambda e: (e.update(counters_available=None), e)[1])(
         terminal_evidence())),
    ("trace", "truncated-int",
     lambda: (lambda e: (e.update(trace_truncated=1), e)[1])(
         terminal_evidence())),
]

# Overlay mutants: neutering an overlay validator (allow-lists
# intact) must flip its negatives to accept — each negative is the
# killing test for its overlay. The five schema-twinned missings are
# the exception: the product schema requires those row keys too, so
# they hold under the mutant (belt-and-braces twin, asserted below).
OVERLAY_MUTANTS = (
    "function_row",
    "capture_module",
    "discovery_row",
    "slot_sizing",
    "caller_reasons_overflow",
    "trace",
)

NON_FLIP_NEGATIVES = {
    "function_row": {"aliased-missing", "module-missing",
                     "ambiguous-missing", "unresolved-missing",
                     "calls-missing"},
}


@contextlib.contextmanager
def neutered_overlay(module, key):
    validators = module._boundary_setup()
    real = validators[key]
    validators[key] = json_schema.Validator(
        True, module.product_schema_path())
    try:
        yield
    finally:
        validators[key] = real


class OverlayTests(unittest.TestCase):
    def test_overlay_positives_pass(self):
        CHECKER.require_typed_entry(profile_with_row())
        CHECKER.require_typed_entry(_sized_live())
        CHECKER.require_typed_entry(_folded_terminal())
        CHECKER.require_typed_entry(terminal_evidence())
        owned = profile_with_row(module=dict(IDENTITY))
        CHECKER.require_typed_entry(owned)
        nulled = profile_with_row(module=None, module_ambiguous=False,
                                  module_unresolved=True)
        CHECKER.require_typed_entry(nulled)

    def test_overlay_negatives_refuse(self):
        for overlay, label, build in OVERLAY_NEGATIVES:
            with self.subTest(overlay=overlay, label=label):
                with self.assertRaisesRegex(AssertionError,
                                            "evidence-boundary: "):
                    CHECKER.require_typed_entry(build())

    def test_every_overlay_field_has_a_negative(self):
        by_overlay = {}
        for overlay, label, _ in OVERLAY_NEGATIVES:
            by_overlay.setdefault(overlay, []).append(label)
        # Each overlay row's stem must appear in some negative label;
        # the table and the labels are reviewed together.
        stems = {
            "function_row": {"aliased", "module", "ambiguous",
                             "unresolved", "forwarding", "calls", "errors",
                             "pending", "in-flight", "latency", "rv-counts",
                             "rv-names"},
            "capture_module": {"path", "dev", "ino", "sha256", "build"},
            "discovery_row": {"dev", "ino", "sha256", "path", "build",
                              "objects", "object"},
            "slot_sizing": {"stats", "requested", "cpus"},
            "caller_reasons_overflow": {"folded", "rows"},
            "trace": {"final-drain", "privacy-mode", "capture-aborted",
                      "counters", "truncated"},
        }
        for overlay, wanted in stems.items():
            labels = " ".join(by_overlay[overlay])
            for stem in wanted:
                self.assertIn(
                    stem, labels,
                    f"{overlay} stem without a negative: {stem}")


class FormTests(unittest.TestCase):
    def test_v3_form_positives(self):
        CHECKER.require_typed_entry(profile_doc())
        CHECKER.require_typed_entry(metrics_doc())

    def test_historical_form_positive(self):
        CHECKER.require_typed_entry(historical_doc())

    def test_terminal_form_positive(self):
        CHECKER.require_typed_entry(terminal_evidence())

    def test_historical_drops_match_the_retained_shape(self):
        # The boundary's historical required set is the product
        # required set minus the drops the twin
        # exact_evidence_keys(historical=True) permits absent: a
        # retained document missing a retained key is refused, and a
        # dropped key mistyped is still refused (types stay enforced).
        missing = historical_doc()
        del missing["evidence"]["slots"]
        with self.assertRaisesRegex(AssertionError, "evidence-boundary: "):
            CHECKER.require_typed_entry(missing)
        mistyped = historical_doc()
        mistyped["evidence"]["scheduling"] = "x"
        with self.assertRaisesRegex(AssertionError, "evidence-boundary: "):
            CHECKER.require_typed_entry(mistyped)
        untagged = historical_doc()
        untagged["schema"] = CHECKER.METRICS_SCHEMA
        with self.assertRaisesRegex(AssertionError, "evidence-boundary: "):
            CHECKER.require_typed_entry(untagged)

    def test_live_documents_refuse_terminal_only_keys(self):
        for key in ("caller_reasons_overflow", "final_drain",
                    "privacy_mode", "capture_aborted",
                    "counters_available", "trace_truncated"):
            with self.subTest(key=key):
                document = profile_doc()
                document["evidence"][key] = (
                    {"folded_lines": 2, "folded_rows": 1}
                    if key == "caller_reasons_overflow" else None)
                with self.assertRaisesRegex(AssertionError,
                                            "evidence-boundary: "):
                    CHECKER.require_typed_entry(document)

    def test_cross_form_documents_fail(self):
        # A v3 document is not terminal evidence (trace keys missing).
        with self.assertRaisesRegex(AssertionError, "evidence-boundary: "):
            CHECKER.require_terminal_evidence(profile_doc()["evidence"])
        # Terminal evidence is not a v3 document (no header).
        with self.assertRaisesRegex(AssertionError, "evidence-boundary: "):
            CHECKER.require_v3_document(terminal_evidence())
        # A retained document is not a v3 document (predated keys).
        with self.assertRaisesRegex(AssertionError, "evidence-boundary: "):
            CHECKER.require_v3_document(historical_doc())
        # A v3 document is not a retained document (v3-only keys ride
        # the schema the historical tag refuses... or the tag itself).
        with self.assertRaisesRegex(AssertionError, "evidence-boundary: "):
            CHECKER.require_historical_document(profile_doc())

    def test_malformed_tops_die_in_the_terminal_form(self):
        for bad in ([1, 2], {"functions": []}, {"schema": "x"},
                    {"evidence": {}}, None, 42, "x"):
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaisesRegex(AssertionError,
                                            "evidence-boundary: "):
                    CHECKER.require_typed_entry(bad)

    def test_unknown_tag_dies_on_the_v3_enum_naming_it(self):
        bad = {"schema": "WRONG-tag", "lane": "x", "evidence": {}}
        with self.assertRaisesRegex(AssertionError, "WRONG-tag"):
            CHECKER.require_typed_entry(bad)


# Every committed real capture: the nullable pairs (freshness
# asserted by the emitting Rust tests in src/render.rs) plus the
# release-capture upgrade fixtures. A new real capture joins this
# list deliberately; the count pins the corpus.
REAL_CAPTURES = (
    ("nullable-pairs", "profile-none"),
    ("nullable-pairs", "profile-some"),
    ("nullable-pairs", "profile-legacy"),
    ("nullable-pairs", "metrics-none"),
    ("nullable-pairs", "metrics-some"),
    ("nullable-pairs", "metrics-stale"),
    ("nullable-pairs", "metrics-k0-latency"),
    ("nullable-pairs", "metrics-k0-refused"),
    ("nullable-pairs", "metrics-legacy"),
    ("upgrade", "v071-observed-profile"),
    ("upgrade", "v071-observed-metrics"),
    ("upgrade", "v072-observed-profile"),
    ("upgrade", "v072-observed-metrics"),
    ("upgrade", "v071-observed-profile-signer"),
)


def real_capture_documents():
    assert len(REAL_CAPTURES) == 14, REAL_CAPTURES
    documents = []
    for directory, name in REAL_CAPTURES:
        path = ROOT / "tests" / "fixtures" / directory / f"{name}.json"
        documents.append((name, json.loads(
            path.read_text(encoding="utf-8"))))
    return documents


def mutate_capture(document):
    """Per-field mutations; every one must fail the boundary."""
    base = copy.deepcopy(document)
    mutations = []
    dropped = copy.deepcopy(base)
    del dropped["evidence"]["slots"]
    mutations.append(("drop-required-evidence-key", dropped))
    unknown = copy.deepcopy(base)
    unknown["evidence"]["zz_unknown_key"] = 1
    mutations.append(("add-unknown-evidence-key", unknown))
    mistyped = copy.deepcopy(base)
    mistyped["evidence"]["slots"] = True
    mutations.append(("mistype-counter-bool", mistyped))
    floated = copy.deepcopy(base)
    floated["evidence"]["slots"] = 3.0
    mutations.append(("mistype-counter-float", floated))
    empty_owner = copy.deepcopy(base)
    empty_owner["functions"] = [full_row(module={})]
    mutations.append(("empty-dict-owner", empty_owner))
    untyped_row = copy.deepcopy(base)
    untyped_row["functions"] = [full_row(calls="1")]
    mutations.append(("mistype-row-calls", untyped_row))
    untagged = copy.deepcopy(base)
    untagged["schema"] = "WRONG-tag"
    mutations.append(("bogus-schema-tag", untagged))
    unlaned = copy.deepcopy(base)
    del unlaned["lane"]
    mutations.append(("drop-lane", unlaned))
    return mutations


class ProducerCompatTests(unittest.TestCase):
    def test_every_committed_real_capture_passes(self):
        for name, document in real_capture_documents():
            with self.subTest(fixture=name):
                CHECKER.require_typed_entry(document)

    def test_per_field_mutations_fail(self):
        for name, document in real_capture_documents():
            for label, bad in mutate_capture(document):
                with self.subTest(fixture=name, mutation=label):
                    with self.assertRaisesRegex(
                            AssertionError, "evidence-boundary: "):
                        CHECKER.require_typed_entry(bad)


# Lane entries and the boundary-valid base document each takes: every
# entry refuses an extra evidence key and a mistyped counter through
# its own first call (nested entries already at the outer call, which
# runs first by construction).
ENTRY_BASES = {
    "exact_profile_v3_selection": ("profile", ()),
    "exact_metrics_schema": ("metrics", ()),
    "exact_historical_metrics_schema": ("historical", ()),
    "exact_module_ownership": ("profile-row", ()),
    "exact_active_to_empty": ("profile", ()),
    "exact_capture_modules": ("profile", ()),
    "validate_proxy_capacity_fallback": ("metrics", ()),
    "validate_clean_metrics": ("metrics", ("expected",)),
    "validate_lane02_owned_run_metrics": ("metrics", ("expected", "never")),
    "validate_shared_layer_metrics": ("metrics", ("expected",)),
    "validate_lane13_knative_metrics": ("metrics", ("expected",)),
    "validate_canary": ("canary", ()),
    "validate_induced": ("induced", ()),
}

LEAF_ENTRIES = (
    "exact_profile_v3_selection",
    "exact_metrics_schema",
    "exact_historical_metrics_schema",
    "exact_module_ownership",
)

NESTED_ENTRIES = (
    "exact_active_to_empty",
    "exact_capture_modules",
    "validate_proxy_capacity_fallback",
    "validate_clean_metrics",
    "validate_lane02_owned_run_metrics",
    "validate_shared_layer_metrics",
    "validate_lane13_knative_metrics",
    "validate_canary",
    "validate_induced",
)


def entry_base_document(kind):
    if kind == "profile":
        return profile_doc()
    if kind == "profile-row":
        return profile_with_row(module=dict(IDENTITY))
    if kind == "metrics":
        return metrics_doc()
    if kind == "historical":
        return historical_doc()
    raise AssertionError(f"unknown entry kind: {kind}")


def call_entry(module, name, document):
    """Call a lane entry with dummy trailing args (the boundary fires
    first, so trailing args never matter for refusal proofs)."""
    return call_entry_fn(getattr(module, name), module, name, document)


def call_entry_fn(function, module, name, document):
    if name == "validate_canary":
        lane = ("default-safe-profile" if document.get("schema") ==
                module.PROFILE_SCHEMA
                else "aggregate-only-metrics"
                if isinstance(document, dict) and "schema" in document
                else "default-safe-trace")
        return function(lane, document)
    if name == "validate_induced":
        return function("G1", document)
    if name == "validate_clean_metrics":
        return function(document, {})
    if name == "validate_lane02_owned_run_metrics":
        return function(document, {}, "never")
    if name == "validate_shared_layer_metrics":
        return function(document, {})
    if name == "validate_lane13_knative_metrics":
        return function(document, {})
    return function(document)


def checker_tree():
    return ast.parse(CHECKER_PATH.read_text(encoding="utf-8"))


def entry_node(tree, name):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"no entry: {name}")


def first_call_statement(node):
    for statement in node.body:
        if (isinstance(statement, ast.Expr)
                and isinstance(statement.value, ast.Constant)
                and isinstance(statement.value.value, str)):
            continue
        return statement
    raise AssertionError(f"empty entry: {node.name}")


def unwire_entry(module, name):
    """A copy of the entry with its boundary call deleted: leaf
    entries must flip a refusal to an accept (the wiring proof that
    the call is load-bearing, not merely present)."""
    node = entry_node(checker_tree(), name)
    segment = ast.get_source_segment(
        CHECKER_PATH.read_text(encoding="utf-8"), node)
    func = ast.parse(segment).body[0]
    for index, statement in enumerate(func.body):
        if (isinstance(statement, ast.Expr)
                and isinstance(statement.value, ast.Call)
                and getattr(statement.value.func, "id", "") ==
                "require_typed_entry"):
            del func.body[index]
            break
    else:
        raise AssertionError(f"no boundary call in {name}")
    namespace = dict(module.__dict__)
    exec(compile(ast.fix_missing_locations(
        ast.Module(body=[func], type_ignores=[])),
        "<unwired>", "exec"), namespace)
    return namespace[name]


def leaf_flip_document(name):
    """Boundary-invalid but downstream-accepting per leaf entry."""
    if name == "exact_module_ownership":
        return profile_with_row(module={})
    if name == "exact_historical_metrics_schema":
        document = historical_doc()
    elif name == "exact_metrics_schema":
        document = metrics_doc()
    else:
        document = profile_doc()
    document["evidence"]["scan_ms"] = "x"
    return document


class WiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = checker_tree()

    def test_every_entry_calls_the_boundary_first(self):
        self.assertEqual(len(ENTRY_BASES), 13)
        for name in ENTRY_BASES:
            with self.subTest(entry=name):
                statement = first_call_statement(
                    entry_node(self.tree, name))
                self.assertIsInstance(statement, ast.Expr)
                call = statement.value
                self.assertIsInstance(call, ast.Call)
                self.assertEqual(call.func.id, "require_typed_entry")
                self.assertEqual(len(call.args), 1)

    def test_every_entry_refuses_an_extra_key_and_a_mistype(self):
        for name, (kind, _) in ENTRY_BASES.items():
            if kind == "canary":
                bases = [("profile", profile_doc()),
                         ("metrics", metrics_doc()),
                         ("trace", terminal_evidence())]
            elif kind == "induced":
                bases = [("profile", profile_doc())]
            else:
                bases = [(kind, entry_base_document(kind))]
            for label, base in bases:
                with self.subTest(entry=name, base=label):
                    extra = copy.deepcopy(base)
                    holder = extra if label == "trace" else extra["evidence"]
                    holder["zz_extra_key"] = 1
                    with self.assertRaisesRegex(
                            AssertionError, "evidence-boundary: "):
                        call_entry(CHECKER, name, extra)
                    mistyped = copy.deepcopy(base)
                    holder = (mistyped if label == "trace"
                              else mistyped["evidence"])
                    holder["scan_ms"] = "x"
                    with self.assertRaisesRegex(
                            AssertionError, "evidence-boundary: "):
                        call_entry(CHECKER, name, mistyped)

    def test_leaf_removal_flips_refusal_to_accept(self):
        module = load_checker("check_capture_evidence_unwired")
        for name in LEAF_ENTRIES:
            with self.subTest(entry=name):
                with self.assertRaisesRegex(
                        AssertionError, "evidence-boundary: "):
                    call_entry(module, name, leaf_flip_document(name))
                unwired = unwire_entry(module, name)
                unwired(leaf_flip_document(name))

    def test_nested_removal_stays_refused_by_inner_entries(self):
        # Nested entries re-validate the same document downstream, so
        # removing one outer call cannot flip a verdict by
        # construction; the outer call still fires first (proved by
        # the refusal pins above) and guards the entry's own
        # pre-reads. Verified here on every nested entry.
        self.assertEqual(len(LEAF_ENTRIES) + len(NESTED_ENTRIES), 13)
        module = load_checker("check_capture_evidence_nested")
        for name in NESTED_ENTRIES:
            with self.subTest(entry=name):
                kind = ENTRY_BASES[name][0]
                if name == "exact_active_to_empty":
                    # History the entry walks past to the inner call.
                    evidence = CHECKER.evidence_fixture(
                        CHECKER.LEGACY_SURFACES)
                    evidence.update(table_entries=68, slots=68,
                                    active_slots=68, attached_probes=136)
                    bad = CHECKER.document_fixture(evidence)
                elif kind in ("canary", "induced"):
                    bad = profile_doc()
                else:
                    bad = entry_base_document(kind)
                bad["evidence"]["scan_ms"] = "x"
                unwired = unwire_entry(module, name)
                with self.assertRaisesRegex(
                        AssertionError, "evidence-boundary: "):
                    call_entry_fn(unwired, module, name, bad)

    def test_neutering_the_boundary_breaks_the_self_test(self):
        module = load_checker("check_capture_evidence_neutered")
        module.require_v3_document = lambda document: None
        module.require_historical_document = lambda document: None
        module.require_terminal_evidence = lambda document: None
        with self.assertRaises(Exception):
            module.self_test()


class MutationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = load_checker("check_capture_evidence_mutants")

    def test_overlay_mutants_flip_their_negatives(self):
        by_overlay = {}
        for overlay, label, build in OVERLAY_NEGATIVES:
            by_overlay.setdefault(overlay, []).append((label, build))
        self.assertEqual(set(by_overlay), set(OVERLAY_MUTANTS))
        for overlay in OVERLAY_MUTANTS:
            hold = NON_FLIP_NEGATIVES.get(overlay, set())
            with neutered_overlay(self.module, overlay):
                for label, build in by_overlay[overlay]:
                    if label in hold:
                        continue
                    with self.subTest(overlay=overlay, label=label):
                        self.module.require_typed_entry(build())

    def test_schema_twinned_negatives_hold_under_overlay_mutants(self):
        by_overlay = {}
        for overlay, label, build in OVERLAY_NEGATIVES:
            by_overlay.setdefault(overlay, []).append((label, build))
        for overlay, labels in NON_FLIP_NEGATIVES.items():
            with neutered_overlay(self.module, overlay):
                for label, build in by_overlay[overlay]:
                    if label not in labels:
                        continue
                    with self.subTest(overlay=overlay, label=label):
                        with self.assertRaisesRegex(
                                AssertionError, "evidence-boundary: "):
                            self.module.require_typed_entry(build())

    def test_overlay_validators_derive_from_their_tables(self):
        validators = CHECKER._boundary_setup()

        def root(key):
            validator = validators[key]
            return validator.store.documents[validator.root_key][0]

        row = root("function_row")
        self.assertEqual(
            row["required"],
            [field for field, _, _ in
             CHECKER._FUNCTION_ROW_OVERLAY_FIELDS])
        self.assertEqual(
            set(row["properties"]),
            {field for field, _, _ in
             CHECKER._FUNCTION_ROW_OVERLAY_FIELDS})
        module = root("capture_module")
        self.assertEqual(
            module["required"],
            [field for field, _, _ in
             CHECKER._CAPTURE_MODULE_OVERLAY_FIELDS])
        self.assertFalse(module["additionalProperties"])
        discovery = root("discovery_row")
        self.assertEqual(
            discovery["required"],
            [field for field, _, _ in
             CHECKER._DISCOVERY_ROW_OVERLAY_FIELDS] + ["objects"])
        self.assertEqual(
            root("slot_sizing"), CHECKER._SLOT_SIZING_FRAGMENT)
        self.assertEqual(
            root("caller_reasons_overflow"),
            CHECKER._CALLER_REASONS_OVERFLOW_FRAGMENT)
        trace = root("trace")
        self.assertEqual(
            trace["required"],
            [field for field, _, _ in CHECKER._TRACE_KEY_OVERLAY_FIELDS])

    def test_allow_list_mutants_flip_their_positives(self):
        with mutant_tables(
                self.module, _LIVE_EVIDENCE_ADDITIVE_KEYS=frozenset()):
            with self.assertRaisesRegex(AssertionError,
                                        "evidence-boundary: "):
                self.module.require_typed_entry(_sized_live())
        with mutant_tables(
                self.module,
                _TERMINAL_EVIDENCE_ADDITIVE_KEYS=frozenset()):
            with self.assertRaisesRegex(AssertionError,
                                        "evidence-boundary: "):
                self.module.require_typed_entry(terminal_evidence())

    def test_form_mutants_flip_their_negatives(self):
        forms = {
            "require_v3_document": [
                lambda: (lambda d: (d["evidence"].pop("slots"),
                                    d)[1])(profile_doc()),
                lambda: (lambda d: (d["evidence"].update(
                    zz_unknown=1), d)[1])(profile_doc()),
            ],
            "require_historical_document": [
                lambda: (lambda d: (d["evidence"].pop("slots"),
                                    d)[1])(historical_doc()),
            ],
            "require_terminal_evidence": [
                lambda: (lambda e: (e.pop("slots"), e)[1])(
                    terminal_evidence()),
                lambda: (lambda e: (e.update(zz_unknown=1), e)[1])(
                    terminal_evidence()),
            ],
        }
        for form, builds in forms.items():
            real = getattr(self.module, form)
            setattr(self.module, form, lambda document: None)
            try:
                for build in builds:
                    (self.module.require_v3_document
                     if form == "require_v3_document"
                     else self.module.require_historical_document
                     if form == "require_historical_document"
                     else self.module.require_terminal_evidence)(build())
            finally:
                setattr(self.module, form, real)

    def test_dispatch_mutants_flip_their_positives(self):
        # Each dispatch arm routes a form nothing else accepts: forcing
        # a form refuses the other forms' positives.
        module = self.module
        real_terminal = module.require_terminal_evidence
        module.require_terminal_evidence = module.require_v3_document
        try:
            with self.assertRaisesRegex(AssertionError,
                                        "evidence-boundary: "):
                module.require_typed_entry(terminal_evidence())
        finally:
            module.require_terminal_evidence = real_terminal
        real_historical = module.require_historical_document
        module.require_historical_document = module.require_v3_document
        try:
            with self.assertRaisesRegex(AssertionError,
                                        "evidence-boundary: "):
                module.require_typed_entry(historical_doc())
        finally:
            module.require_historical_document = real_historical


if __name__ == "__main__":
    unittest.main()
