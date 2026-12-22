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
- every schema-unbounded producer integer carries its u64 ceiling
  (one path table, per-path killing negatives, inventory-pinned both
  directions against the committed schema);
- a committed refusal corpus (every pre-fix5 refusal stays refused,
  through the entry and both real lanes);
- the three forms (v3, retained-historical, terminal-trace) route and
  refuse correctly, and cross-form documents fail;
- every committed real capture passes, and per-field mutations fail
  (real-producer compatibility, the killing test for over-strictness
  and blanket relaxation alike);
- every lane entry calls the boundary first (AST pin), every leaf
  entry's call flips a refusal to an accept when removed, and
  neutering the boundary breaks the checker self-test (wiring);
- a mutation sweep: neutering each overlay, form, allow-list and
  dispatch arm flips its tests (each new check is load-bearing),
  and every mutant proof asserts through the real entry point (AST
  pin: a no-op mutant test fails here).
"""

import ast
import contextlib
import copy
import importlib.util
import inspect
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts" / "check-capture-evidence.py"
FIPS_INTERNAL_CHECKS_PATH = (
    ROOT / "scripts" / "ci" / "fips_internal_checks.py")
SCHEMA_PATH = ROOT / "docs" / "schema" / "observed-profile-v3.schema.json"

sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests" / "python"))
import json_schema  # noqa: E402


def load_checker(name="check_capture_evidence_boundary"):
    spec = importlib.util.spec_from_file_location(name, CHECKER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_fips_internal_checks(name="fips_internal_checks"):
    spec = importlib.util.spec_from_file_location(
        name, FIPS_INTERNAL_CHECKS_PATH)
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
        # The v3 node is the committed schema plus the single-table
        # additive allowance (untyped here; overlay validators type
        # each key). Every additive key must be absent committed.
        live = CHECKER._LIVE_EVIDENCE_ADDITIVE_KEYS
        self.assertTrue(live)
        for key in live:
            self.assertEqual(
                loaded["properties"]["evidence"]["properties"][key],
                True)
            self.assertNotIn(
                key,
                committed["properties"]["evidence"]["properties"])
        stripped = copy.deepcopy(loaded)
        for key in live:
            del stripped["properties"]["evidence"]["properties"][key]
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


def _target_with(**overrides):
    target = {"object": dict(IDENTITY), "file_offset": 4096}
    target.update(overrides)
    return _row_with(target=target)


def _ordinals_with(*items):
    return _row_with(ordinals=list(items))


def _fallback_with(**overrides):
    row = {"manifest": 0, "object": 0, "reason": "open_stale",
           "replacement": dict(IDENTITY)}
    row.update(overrides)
    document = profile_doc()
    document["evidence"]["manifest_object_fallbacks"] = [row]
    return document


def _layer_with(**overrides):
    totals = {"logical": {"calls": 4, "errors": 0, "in_flight": 0},
              "forwarding": {"calls": 0, "errors": 0, "in_flight": 0}}
    totals.update(overrides)
    document = profile_doc()
    document["layer_totals"] = totals
    return document


def _layer_totals_null():
    document = profile_doc()
    document["layer_totals"] = None
    return document


def _boundary_validation_errors(module, document):
    """The exact v3 schema+overlay result, for typed path assertions."""
    validators = module._boundary_setup()
    errors = validators["v3"].validate(document)
    errors += module._overlay_document_errors(validators, document)
    return errors


_INTERNAL_TOTAL_DEFAULT = object()


def _count_internal_document(internal=_INTERNAL_TOTAL_DEFAULT,
                             row_internal_calls=0):
    """The producer's complete --count-internal-calls JSON surface."""
    if internal is _INTERNAL_TOTAL_DEFAULT:
        internal = {"calls": 0}
    document = profile_with_row(internal_calls=row_internal_calls)
    row_calls = document["functions"][0]["calls"]
    document["layer_totals"] = {
        "logical": {"calls": row_calls, "errors": 0, "in_flight": 0},
        "forwarding": {"calls": 0, "errors": 0, "in_flight": 0},
        "internal": internal,
    }
    return document


def _object_with(**overrides):
    row = dict(profile_doc()["evidence"]["discovery"][0]["objects"][0])
    row.update(overrides)
    return _discovery_row_with(objects=[row])


def _table_with(**overrides):
    row = dict(profile_doc()["evidence"]["discovery"][0]["tables"][0])
    row.update(overrides)
    return _discovery_row_with(tables=[row])


def _object_missing(*keys):
    row = dict(profile_doc()["evidence"]["discovery"][0]["objects"][0])
    for key in keys:
        del row[key]
    return _discovery_row_with(objects=[row])


def _table_missing(*keys):
    row = dict(profile_doc()["evidence"]["discovery"][0]["tables"][0])
    for key in keys:
        del row[key]
    return _discovery_row_with(tables=[row])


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


def _uretprobe_with(override):
    document = profile_doc()
    document["evidence"]["uretprobe_override"] = override
    return document


def _uretprobe_missing(*keys):
    override = {"flag": CHECKER.URETPROBE_OVERRIDE_FLAG,
                "reason": "x"}
    for key in keys:
        del override[key]
    return _uretprobe_with(override)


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
    ("function_row", "names-missing",
     lambda: _row_missing("names")),
    ("function_row", "target-missing",
     lambda: _row_missing("target")),
    ("function_row", "ordinals-missing",
     lambda: _row_missing("ordinals")),
    ("function_row", "row-extra-key",
     lambda: _row_with(zz_unknown=1)),
    ("function_row", "target-extra-key",
     lambda: _target_with(note="x")),
    ("function_row", "target-dev-arity",
     lambda: _target_with(
         object={"dev": [8], "ino": 1, "sha256": None})),
    ("function_row", "target-dev-over-u64",
     lambda: _target_with(
         object={"dev": [8, 1 << 64], "ino": 1,
                 "sha256": None})),
    ("function_row", "target-ino-over-u64",
     lambda: _target_with(
         object={"dev": [8, 1], "ino": 1 << 64,
                 "sha256": None})),
    ("function_row", "target-object-empty",
     lambda: _target_with(object={})),
    ("function_row", "target-object-extra-key",
     lambda: _target_with(
         object={**IDENTITY, "note": "x"})),
    ("function_row", "target-file-offset-over-u64",
     lambda: _target_with(file_offset=1 << 64)),
    ("function_row", "ordinals-table-offset-over-u64",
     lambda: _ordinals_with({"table_file_offset": 1 << 64,
                             "ordinal": 1})),
    ("function_row", "ordinals-item-extra-key",
     lambda: _ordinals_with({"table_file_offset": 1, "ordinal": 1,
                             "note": "x"})),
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
    ("discovery_row", "missing-sources",
     lambda: _discovery_row_missing("sources")),
    ("discovery_row", "sources-str",
     lambda: _discovery_row_with(sources="scan")),
    ("discovery_row", "missing-tables",
     lambda: _discovery_row_missing("tables")),
    ("discovery_row", "tables-str",
     lambda: _discovery_row_with(tables="scan")),
    ("discovery_row", "missing-corroborated",
     lambda: _discovery_row_missing("corroborated")),
    ("discovery_row", "corroborated-str",
     lambda: _discovery_row_with(corroborated="yes")),
    ("discovery_row", "missing-corroboration",
     lambda: _discovery_row_missing("corroboration")),
    ("discovery_row", "corroboration-str",
     lambda: _discovery_row_with(corroboration="scan")),
    ("discovery_row", "missing-skipped",
     lambda: _discovery_row_missing("skipped")),
    ("discovery_row", "skipped-str",
     lambda: _discovery_row_with(skipped="x")),
    ("discovery_row", "skipped-item-missing-reason",
     lambda: _discovery_row_with(skipped=[{"name": "x"}])),
    ("discovery_row", "skipped-item-extra-key",
     lambda: _discovery_row_with(
         skipped=[{"name": "x", "reason": "y", "note": 1}])),
    ("discovery_row", "interfaces-str",
     lambda: _discovery_row_with(interfaces="x")),
    ("discovery_row", "interfaces-over-u64",
     lambda: _discovery_row_with(interfaces=1 << 64)),
    ("discovery_row", "row-extra-key",
     lambda: _discovery_row_with(zz_unknown=1)),
    ("discovery_row", "object-missing-path",
     lambda: _object_missing("path")),
    ("discovery_row", "object-missing-sources",
     lambda: _object_missing("sources")),
    ("discovery_row", "object-missing-build-id",
     lambda: _object_missing("build_id")),
    ("discovery_row", "object-build-id-null",
     lambda: _object_with(build_id=None)),
    ("discovery_row", "object-note-int",
     lambda: _object_with(note=1)),
    ("discovery_row", "object-identity-source-missing",
     lambda: _object_missing("identity_source")),
    ("discovery_row", "object-extra-key",
     lambda: _object_with(zz_unknown=1)),
    ("discovery_row", "table-missing-version",
     lambda: _table_missing("version")),
    ("discovery_row", "table-version-arity",
     lambda: _table_with(version=[2])),
    ("discovery_row", "table-version-bool",
     lambda: _table_with(version=[2, True])),
    ("discovery_row", "table-entries-over-u64",
     lambda: _table_with(entries=1 << 64)),
    ("discovery_row", "table-file-offset-over-u64",
     lambda: _table_with(file_offset=1 << 64)),
    ("discovery_row", "table-exports-over-u64",
     lambda: _table_with(exports_agreeing=1 << 64)),
    ("discovery_row", "table-extra-key",
     lambda: _table_with(zz_unknown=1)),
    ("discovery_row", "watch-state-missing",
     lambda: _discovery_row_with(
         watch={"since_ns": None})),
    ("discovery_row", "attached-at-str",
     lambda: _discovery_row_with(attached_at_ns="x")),
    ("discovery_row", "first-attached-str",
     lambda: _discovery_row_with(first_attached_at_ns="x")),
    ("discovery_row", "first-attach-point-missing-began",
     lambda: _discovery_row_with(
         first_attach_points=[{"file_offset": 1,
                               "attached_ns": 2}])),
    ("discovery_row", "unobserved-window-missing-reason",
     lambda: _discovery_row_with(
         unobserved_windows=[{"start_ns": 1, "end_ns": 2}])),
    ("discovery_row", "coverage-retired-str",
     lambda: _discovery_row_with(coverage_retired_folded="x")),
    ("discovery_row", "first-loaded-by-missing-loads",
     lambda: _discovery_row_with(
         first_loaded_by={"exe": None,
                          "exe_unknown_reason": None})),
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
    ("manifest_replacement", "replacement-empty",
     lambda: _fallback_with(replacement={})),
    ("manifest_replacement", "replacement-dev-arity",
     lambda: _fallback_with(
         replacement={"dev": [8], "ino": 1, "sha256": None})),
    ("manifest_replacement", "replacement-ino-over-u64",
     lambda: _fallback_with(
         replacement={"dev": [8, 1], "ino": 1 << 64,
                      "sha256": None})),
    ("manifest_replacement", "replacement-extra-key",
     lambda: _fallback_with(
         replacement={**IDENTITY, "note": "x"})),
    ("manifest_replacement", "replacement-missing",
     lambda: (lambda d: (d["evidence"][
         "manifest_object_fallbacks"][0].pop(
             "replacement"), d)[1])(_fallback_with())),
    ("layer_totals", "calls-over-u64",
     lambda: _layer_with(
         logical={"calls": 1 << 64, "errors": 0,
                  "in_flight": 0})),
    ("layer_totals", "missing-logical",
     lambda: (lambda d: (d["layer_totals"].pop(
         "logical"), d)[1])(_layer_with())),
    ("layer_totals", "forwarding-str",
     lambda: _layer_with(forwarding="x")),
    ("layer_totals", "extra-key",
     lambda: _layer_with(note="x")),
    ("layer_totals", "totals-null",
     lambda: _layer_totals_null()),
    ("layer_totals", "internal-missing-calls",
     lambda: _count_internal_document(internal={})),
    ("layer_totals", "internal-calls-str",
     lambda: _count_internal_document(internal={"calls": "0"})),
    ("layer_totals", "internal-calls-over-u64",
     lambda: _count_internal_document(internal={"calls": 1 << 64})),
    ("layer_totals", "internal-errors-extra",
     lambda: _count_internal_document(
         internal={"calls": 0, "errors": 0})),
    ("layer_totals", "internal-in-flight-extra",
     lambda: _count_internal_document(
         internal={"calls": 0, "in_flight": 0})),
    ("layer_totals", "internal-extra-key",
     lambda: _count_internal_document(
         internal={"calls": 0, "zz_extra": 1})),
    ("uretprobe_override", "uretprobe-extra-key",
     lambda: _uretprobe_with(
         {"flag": CHECKER.URETPROBE_OVERRIDE_FLAG,
          "reason": "x", "zz_extra": 1})),
    ("uretprobe_override", "uretprobe-flag-wrong",
     lambda: _uretprobe_with(
         {"flag": "--wrong-flag", "reason": "x"})),
    ("uretprobe_override", "uretprobe-reason-empty",
     lambda: _uretprobe_with(
         {"flag": CHECKER.URETPROBE_OVERRIDE_FLAG,
          "reason": ""})),
    ("uretprobe_override", "uretprobe-flag-missing",
     lambda: _uretprobe_missing("flag")),
    ("uretprobe_override", "uretprobe-reason-missing",
     lambda: _uretprobe_missing("reason")),
]

# Null/presence sweep for every overlay application site. The class is
# a checker that uses value.is-not-None where the contract is key
# presence. Sites marked schema-owned are unreachable as false accepts
# because the product schema already refuses null at the carrier; the
# intentional-null site is part of the product contract; the
# presence-overlay sites test key presence itself and refuse null.
NULL_PRESENCE_OVERLAY_SITES = {
    "function_row": (
        "schema-owned",
        "$.functions is schema-typed as an array before row overlays run"),
    "capture_module": (
        "schema-owned",
        "$.capture.modules is schema-typed as an array before row "
        "overlays run"),
    "discovery_row": (
        "schema-owned",
        "$.evidence.discovery is schema-typed as an array before row "
        "overlays run"),
    "slot_sizing": (
        "presence-overlay",
        "the evidence key presence check sends explicit null to the overlay"),
    "caller_reasons_overflow": (
        "presence-overlay",
        "the terminal evidence key presence check sends explicit null "
        "to the overlay"),
    "trace": (
        "schema-owned",
        "bare terminal evidence is schema-typed as an object before "
        "the trace overlay runs"),
    "manifest_replacement": (
        "schema-owned",
        "replacement is schema-typed as an object before the "
        "replacement overlay runs"),
    "layer_totals": (
        "presence-overlay",
        "the document key presence check sends explicit null to the overlay"),
    "uretprobe_override": (
        "intentional-null",
        "the product schema declares null valid; only an object enters "
        "the closed overlay"),
}


# Overlay mutants: neutering an overlay validator (allow-lists
# intact) must flip its negatives to accept — each negative is the
# killing test for its overlay. The schema/ceiling-twinned missings,
# closings and ceilings are the exception: the product schema or the
# u64 ceiling table refuses those nodes too, so they hold under the
# mutant (belt-and-braces twin, asserted below).
OVERLAY_MUTANTS = (
    "function_row",
    "capture_module",
    "discovery_row",
    "slot_sizing",
    "caller_reasons_overflow",
    "trace",
    "manifest_replacement",
    "layer_totals",
    "uretprobe_override",
)

NON_FLIP_NEGATIVES = {
    "function_row": {"aliased-missing", "module-missing",
                     "ambiguous-missing", "unresolved-missing",
                     "calls-missing", "names-missing",
                     "target-missing", "ordinals-missing",
                     "target-extra-key", "target-object-empty",
                     "target-object-extra-key",
                     "ordinals-item-extra-key"},
    "manifest_replacement": {"replacement-missing"},
    "layer_totals": {"internal-calls-over-u64"},
    "uretprobe_override": {"uretprobe-flag-wrong",
                           "uretprobe-reason-empty",
                           "uretprobe-flag-missing",
                           "uretprobe-reason-missing"},
}

# Test classes whose every test must assert at least once through
# require_typed_entry (pinned by
# test_mutation_tests_assert_through_the_entry_point).
MUTATION_PROOF_CLASSES = ("MutationTests", "CeilingTests")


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
        CHECKER.require_typed_entry(_fallback_with())
        CHECKER.require_typed_entry(_layer_with())
        CHECKER.require_typed_entry(_count_internal_document())
        annotated = profile_with_row(
            unnamed_reasons=["heuristic_table"],
            initialization={"outcome": "ok"})
        CHECKER.require_typed_entry(annotated)
        ordinal = _ordinals_with({"table_file_offset": None,
                                  "ordinal": 3})
        CHECKER.require_typed_entry(ordinal)
        armed = _uretprobe_with(
            {"flag": CHECKER.URETPROBE_OVERRIDE_FLAG,
             "reason": "confined-target review"})
        CHECKER.require_typed_entry(armed)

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
                             "rv-names", "names", "target", "ordinals",
                             "row-extra-key"},
            "capture_module": {"path", "dev", "ino", "sha256", "build"},
            "discovery_row": {"dev", "ino", "sha256", "path", "build",
                              "objects", "object", "sources", "tables",
                              "table", "corroborated", "corroboration",
                              "skipped", "interfaces", "watch",
                              "attached", "first-attached",
                              "first-attach-point",
                              "unobserved-window", "coverage-retired",
                              "first-loaded-by", "row-extra-key"},
            "slot_sizing": {"stats", "requested", "cpus"},
            "caller_reasons_overflow": {"folded", "rows"},
            "trace": {"final-drain", "privacy-mode", "capture-aborted",
                      "counters", "truncated"},
            "manifest_replacement": {"replacement"},
            "layer_totals": {"calls", "logical", "forwarding",
                             "internal", "extra-key"},
            "uretprobe_override": {"flag", "reason", "extra-key"},
        }
        for overlay, wanted in stems.items():
            labels = " ".join(by_overlay[overlay])
            for stem in wanted:
                self.assertIn(
                    stem, labels,
                    f"{overlay} stem without a negative: {stem}")

    def test_null_presence_site_table_covers_every_overlay(self):
        self.assertEqual(
            set(NULL_PRESENCE_OVERLAY_SITES), set(OVERLAY_MUTANTS))
        kinds = {kind for kind, _ in NULL_PRESENCE_OVERLAY_SITES.values()}
        self.assertEqual(
            kinds, {"schema-owned", "presence-overlay", "intentional-null"})
        sites = NULL_PRESENCE_OVERLAY_SITES.items()
        for overlay, (kind, reason) in sites:
            with self.subTest(overlay=overlay):
                self.assertTrue(reason)

    def test_null_presence_class_twins(self):
        def functions_null():
            document = profile_doc()
            document["functions"] = None
            return document

        def modules_null():
            document = profile_doc()
            document["capture"]["modules"] = None
            return document

        def discovery_null():
            document = profile_doc()
            document["evidence"]["discovery"] = None
            return document

        def sizing_null():
            document = profile_doc()
            document["evidence"]["slot_sizing"] = None
            return document

        def folded_null():
            evidence = terminal_evidence()
            evidence["caller_reasons_overflow"] = None
            return evidence

        def replacement_null():
            return _fallback_with(replacement=None)

        refused = (
            ("terminal-evidence-null", lambda: None),
            ("functions-null", functions_null),
            ("modules-null", modules_null),
            ("discovery-null", discovery_null),
            ("slot-sizing-null", sizing_null),
            ("caller-reasons-null", folded_null),
            ("replacement-null", replacement_null),
            ("layer-totals-null", _layer_totals_null),
        )
        for label, build in refused:
            with self.subTest(case=label):
                with self.assertRaisesRegex(AssertionError,
                                            "evidence-boundary: "):
                    CHECKER.require_typed_entry(build())
        # Declared nullable product surface: null is valid and never an
        # empty object; the closed overlay applies only when an object
        # is present.
        CHECKER.require_typed_entry(_uretprobe_with(None))

    def test_overlay_validators_derive_from_their_tables(self):
        validators = CHECKER._boundary_setup()

        def root(key):
            validator = validators[key]
            return validator.store.documents[validator.root_key][0]

        def check_row_table(key, table):
            node = root(key)
            self.assertEqual(
                node["required"],
                [field for field, _, wanted, _ in table
                 if wanted])
            self.assertEqual(
                set(node["properties"]),
                {field for field, _, _, _ in table})
            for field, fragment, _, _ in table:
                self.assertEqual(
                    node["properties"][field], fragment,
                    f"{key}.{field}")
            self.assertFalse(node["additionalProperties"])

        check_row_table(
            "function_row", CHECKER._FUNCTION_ROW_OVERLAY_FIELDS)
        check_row_table(
            "capture_module", CHECKER._CAPTURE_MODULE_OVERLAY_FIELDS)
        check_row_table(
            "discovery_row", CHECKER._DISCOVERY_ROW_OVERLAY_FIELDS)
        additive = {
            key: fragment
            for key, _, fragment, _, _ in CHECKER._BOUNDARY_ADDITIVE
        }
        self.assertEqual(root("slot_sizing"),
                         additive["slot_sizing"])
        self.assertEqual(root("caller_reasons_overflow"),
                         additive["caller_reasons_overflow"])
        trace = root("trace")
        self.assertEqual(
            trace["required"],
            [key for key, _, _, terminal_required, _
             in CHECKER._BOUNDARY_ADDITIVE
             if terminal_required])
        self.assertEqual(
            set(trace["properties"]), CHECKER._TRACE_KEY_NAMES)
        self.assertEqual(root("manifest_replacement"),
                         CHECKER._MANIFEST_REPLACEMENT_FRAGMENT)
        self.assertEqual(root("layer_totals"),
                         CHECKER._LAYER_TOTALS_FRAGMENT)
        self.assertEqual(root("uretprobe_override"),
                         CHECKER._URETPROBE_OVERRIDE_FRAGMENT)
        self.assertEqual(
            CHECKER._LIVE_EVIDENCE_ADDITIVE_KEYS,
            frozenset(key for key, forms, _, _, _
                      in CHECKER._BOUNDARY_ADDITIVE
                      if "live" in forms))
        self.assertEqual(
            CHECKER._TERMINAL_EVIDENCE_ADDITIVE_KEYS,
            frozenset(key for key, forms, _, _, _
                      in CHECKER._BOUNDARY_ADDITIVE
                      if "terminal" in forms))


class InternalCountBoundaryTests(unittest.TestCase):
    def test_internal_fragment_is_optional_closed_and_u64(self):
        fragment = CHECKER._LAYER_TOTALS_FRAGMENT
        self.assertEqual(fragment["required"], ["logical", "forwarding"])
        self.assertEqual(
            set(fragment["properties"]),
            {"logical", "forwarding", "internal"})
        self.assertFalse(fragment["additionalProperties"])
        calls = {
            "type": "integer",
            "minimum": 0,
            "maximum": CHECKER.U64_MAX,
        }
        internal = fragment["properties"]["internal"]
        self.assertEqual(
            internal,
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["calls"],
                "properties": {"calls": calls},
            })
        self.assertEqual(
            internal["properties"]["calls"], calls,
            "the internal-total fragment owns its u64 upper bound")

    def test_producer_count_internal_document_is_exactly_clean(self):
        document = _count_internal_document()
        self.assertEqual(document["functions"][0]["internal_calls"], 0)
        self.assertEqual(document["layer_totals"]["internal"]["calls"], 0)
        self.assertEqual(_boundary_validation_errors(CHECKER, document), [])
        self.assertIsNone(CHECKER.require_typed_entry(document))

    def test_internal_negative_twins_have_exact_error_paths(self):
        over = 1 << 64
        cases = (
            ("missing-calls", {},
             ["$.layer_totals.internal: required property 'calls' is missing"]),
            ("calls-str", {"calls": "0"},
             ["$.layer_totals.internal.calls: is string, expected integer"]),
            ("calls-bool", {"calls": True},
             [f"$.layer_totals.internal.calls: want u64, got {True!r}",
              "$.layer_totals.internal.calls: is boolean, expected integer"]),
            ("calls-negative", {"calls": -1},
             [f"$.layer_totals.internal.calls: want u64, got {-1!r}",
              "$.layer_totals.internal.calls: is below minimum 0"]),
            ("calls-over-u64", {"calls": over},
             [f"$.layer_totals.internal.calls: want u64, got {over!r}",
              "$.layer_totals.internal.calls: exceeds maximum "
              f"{CHECKER.U64_MAX}"]),
            ("errors-extra", {"calls": 0, "errors": 0},
             ["$.layer_totals.internal: additional property 'errors' is not allowed"]),
            ("in-flight-extra", {"calls": 0, "in_flight": 0},
             ["$.layer_totals.internal: additional property 'in_flight' is not allowed"]),
            ("extra-key", {"calls": 0, "zz_extra": 1},
             ["$.layer_totals.internal: additional property 'zz_extra' is not allowed"]),
            ("internal-list", [],
             ["$.layer_totals.internal: is array, expected object"]),
            ("internal-null", None,
             ["$.layer_totals.internal: is null, expected object"]),
        )
        for label, internal, expected in cases:
            with self.subTest(case=label):
                document = _count_internal_document(internal=internal)
                self.assertEqual(
                    _boundary_validation_errors(CHECKER, document), expected)
                with self.assertRaises(AssertionError) as raised:
                    CHECKER.require_typed_entry(document)
                self.assertEqual(
                    str(raised.exception),
                    "evidence-boundary: " + "; ".join(expected))

    def test_layer_totals_null_has_exact_error_path(self):
        document = _count_internal_document()
        document["layer_totals"] = None
        expected = ["$.layer_totals: is null, expected object"]
        self.assertEqual(
            _boundary_validation_errors(CHECKER, document), expected)
        with self.assertRaises(AssertionError) as raised:
            CHECKER.require_typed_entry(document)
        self.assertEqual(
            str(raised.exception),
            "evidence-boundary: " + "; ".join(expected))

    def test_layer_totals_extra_key_has_exact_error_path(self):
        document = _count_internal_document()
        document["layer_totals"]["zz_outer"] = 1
        expected = [
            "$.layer_totals: additional property 'zz_outer' is not allowed"]
        self.assertEqual(
            _boundary_validation_errors(CHECKER, document), expected)
        with self.assertRaises(AssertionError) as raised:
            CHECKER.require_typed_entry(document)
        self.assertEqual(
            str(raised.exception),
            "evidence-boundary: " + "; ".join(expected))

    def test_row_internal_ceiling_has_exact_error_path(self):
        over = 1 << 64
        document = _count_internal_document(row_internal_calls=over)
        expected = [
            f"$.functions[0].internal_calls: want u64, got {over!r}"]
        self.assertEqual(
            _boundary_validation_errors(CHECKER, document), expected)
        with self.assertRaises(AssertionError) as raised:
            CHECKER.require_typed_entry(document)
        self.assertEqual(
            str(raised.exception),
            "evidence-boundary: " + "; ".join(expected))

    def test_row_admission_removal_refuses_the_producer_shape(self):
        module = load_checker("check_capture_evidence_row_admission")
        without = tuple(
            row for row in module._FUNCTION_ROW_OVERLAY_FIELDS
            if row[0] != "internal_calls")
        self.assertEqual(
            len(without), len(module._FUNCTION_ROW_OVERLAY_FIELDS) - 1)
        document = _count_internal_document()
        expected = [
            "$.functions[0]: additional property 'internal_calls' is not allowed"]
        with mutant_tables(
                module, _FUNCTION_ROW_OVERLAY_FIELDS=without):
            self.assertEqual(
                _boundary_validation_errors(module, document), expected)
            with self.assertRaises(AssertionError) as raised:
                module.require_typed_entry(document)
            self.assertEqual(
                str(raised.exception),
                "evidence-boundary: " + "; ".join(expected))

    def test_total_admission_removal_refuses_the_producer_shape(self):
        module = load_checker("check_capture_evidence_total_admission")
        fragment = copy.deepcopy(module._LAYER_TOTALS_FRAGMENT)
        self.assertIn("internal", fragment["properties"])
        del fragment["properties"]["internal"]
        document = _count_internal_document()
        expected = [
            "$.layer_totals: additional property 'internal' is not allowed"]
        with mutant_tables(module, _LAYER_TOTALS_FRAGMENT=fragment):
            self.assertEqual(
                _boundary_validation_errors(module, document), expected)
            with self.assertRaises(AssertionError) as raised:
                module.require_typed_entry(document)
            self.assertEqual(
                str(raised.exception),
                "evidence-boundary: " + "; ".join(expected))

    def test_internal_total_maximum_survives_ceiling_row_removal(self):
        path = ("layer_totals", "internal", "calls")
        self.assertIn(path, CHECKER._U64_CEILING_PATHS)
        over = 1 << 64
        document = _count_internal_document(internal={"calls": over})
        ceiling_error = (
            f"$.layer_totals.internal.calls: want u64, got {over!r}")
        maximum_error = (
            "$.layer_totals.internal.calls: exceeds maximum "
            f"{CHECKER.U64_MAX}")
        self.assertEqual(
            _boundary_validation_errors(CHECKER, document),
            [ceiling_error, maximum_error])
        module = load_checker("check_capture_evidence_internal_ceiling")
        without = tuple(
            item for item in module._U64_CEILING_PATHS if item != path)
        self.assertEqual(
            len(without), len(module._U64_CEILING_PATHS) - 1)
        with mutant_tables(module, _U64_CEILING_PATHS=without):
            self.assertEqual(
                _boundary_validation_errors(module, document),
                [maximum_error])
            with self.assertRaises(AssertionError) as raised:
                module.require_typed_entry(document)
            self.assertEqual(
                str(raised.exception),
                "evidence-boundary: " + maximum_error)

    def test_internal_total_ceiling_remains_a_backup_twin(self):
        path = ("layer_totals", "internal", "calls")
        module = load_checker("check_capture_evidence_internal_backup")
        fragment = copy.deepcopy(module._LAYER_TOTALS_FRAGMENT)
        calls = fragment["properties"]["internal"]["properties"]["calls"]
        self.assertEqual(calls["maximum"], module.U64_MAX)
        del calls["maximum"]
        over = 1 << 64
        document = _count_internal_document(internal={"calls": over})
        ceiling_error = (
            f"$.layer_totals.internal.calls: want u64, got {over!r}")
        with mutant_tables(module, _LAYER_TOTALS_FRAGMENT=fragment):
            self.assertEqual(
                _boundary_validation_errors(module, document),
                [ceiling_error])
            with self.assertRaises(AssertionError):
                module.require_typed_entry(document)
        without = tuple(
            item for item in module._U64_CEILING_PATHS if item != path)
        with mutant_tables(
                module,
                _LAYER_TOTALS_FRAGMENT=fragment,
                _U64_CEILING_PATHS=without):
            self.assertEqual(
                _boundary_validation_errors(module, document), [])
            self.assertIsNone(module.require_typed_entry(document))


class FipsInternalProducerTests(unittest.TestCase):
    """The one real `--count-internal-calls` producer lane.

    The Fedora FIPS cell is the only shell capture lane using the flag.
    Its judge must pass the produced document through the same typed
    capture-evidence boundary before accepting the internal-count split;
    these tests use synthetic producer-shaped documents because the real
    capture needs the privileged Fedora cell.
    """

    def _producer_document(self, row_internal=2, total=2):
        document = _count_internal_document(
            row_internal_calls=row_internal)
        document["layer_totals"]["internal"]["calls"] = total
        return document

    def test_helper_calls_the_boundary_before_accepting_the_split(self):
        helper = load_fips_internal_checks()
        document = self._producer_document()
        seen = []

        def boundary(candidate):
            seen.append(copy.deepcopy(candidate))

        passed, detail = helper.judge_internal_split(
            document, boundary=boundary)
        self.assertTrue(passed, detail)
        self.assertEqual(detail, "evidence boundary, internal=2")
        self.assertEqual(
            seen, [document],
            "the producer document must pass through the checker exactly once")

    def test_helper_real_boundary_refuses_an_over_u64_producer_row(self):
        helper = load_fips_internal_checks()
        document = self._producer_document(row_internal=1 << 64)
        passed, detail = helper.judge_internal_split(document)
        self.assertFalse(passed)
        self.assertIn("capture evidence boundary: ", detail)
        self.assertIn("$.functions[0].internal_calls: want u64", detail)
        self.assertNotIn("rows sum", detail)

    def test_helper_split_negatives_are_exact(self):
        helper = load_fips_internal_checks()

        def boundary(document):
            return None

        cases = []

        missing = self._producer_document()
        del missing["functions"][0]["internal_calls"]
        cases.append(("missing-row", missing,
                      "1/1 rows lack internal_calls; "
                      "layer_totals.internal.calls=2, rows sum to 0; "
                      "no internal calls observed: nesting not provable"))

        missing_layer = self._producer_document()
        del missing_layer["layer_totals"]["internal"]
        cases.append(("missing-layer", missing_layer,
                      "layer_totals.internal.calls missing"))

        mismatch = self._producer_document(total=3)
        cases.append(("mismatch", mismatch,
                      "layer_totals.internal.calls=3, rows sum to 2"))

        zero = self._producer_document(row_internal=0, total=0)
        cases.append(("zero", zero,
                      "no internal calls observed: nesting not provable"))

        for label, document, expected in cases:
            with self.subTest(case=label):
                passed, detail = helper.judge_internal_split(
                    document, boundary=boundary)
                self.assertFalse(passed)
                self.assertEqual(detail, expected)

    def test_boundary_detail_stays_json_record_safe(self):
        helper = load_fips_internal_checks()
        detail = helper._one_line('bad "quoted" \\ path\nnext')
        self.assertNotIn("\n", detail)
        self.assertEqual(
            json.loads('"' + detail + '"'), 'bad "quoted" \\ path next')

    def test_only_fips_lane_is_wired_through_the_helper(self):
        lanes = []
        for path in sorted((ROOT / "scripts").rglob("*.sh")):
            if "--count-internal-calls" in path.read_text(encoding="utf-8"):
                lanes.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(lanes, ["scripts/fips-double-count-cell.sh"])
        script = (ROOT / lanes[0]).read_text(encoding="utf-8")
        invocation = ('if split=$(python3 -I scripts/ci/'
                      'fips_internal_checks.py --judge "$out" 2>&1); then')
        self.assertIn(invocation, script)
        self.assertNotIn("judge_internal()", script)

    @staticmethod
    def _nss_partial_document():
        """The typed shape observed live on NSS FIPS (sm1, cfca64b1d)."""
        return {"evidence": {
            "completeness": "PARTIAL",
            "vendor_interfaces": 3,
            "discovery_conflicts": 1,
            "coverage_retired_slots": 0,
            "learned_proof_gaps": 0,
            "gap_classes": {
                "attribution": {"status": "withheld", "causes": [
                    "semantic_unverified_slots", "discovery_conflicts"]},
                "observation": {"status": "lossy",
                                "causes": ["vendor_interfaces"]},
                "semantics": {"status": "complete", "causes": []},
                "settlement": "proven", "open_calls": 0},
            "discovery": [{"path": "/usr/lib64/libsoftokn3.so",
                           "unobserved_windows": [
                               {"reason": "pre_attach",
                                "start_ns": 1, "end_ns": 2}]}]}}

    def test_driver_external_ledger_and_internal_rows_are_separate(self):
        # Exercise the actual cell entry point without attaching BPF or
        # creating a database. The dormant FC/C counterpart can have
        # internal calls; only its external count belongs to this ledger.
        script = (ROOT / "scripts/fips-double-count-cell.sh").read_text()
        start = script.index("judge_driver() {")
        end = script.index("\n}\n", start) + len("\n}\n")
        command = script[start:end] + '\njudge_driver "$@"'
        full = ("LEDGER init=1 getinterfacelist=1 getinterface=1 slots=2 "
                "open=1 login=1 find_init=1 find=1 find_fini=1 "
                "sign_init=0 sign=0 fini=1")
        aborted = ("LEDGER init=1 getinterfacelist=1 getinterface=1 "
                   "slots=2 open=1 login=1 fini=1")
        names = ["C_Initialize", "C_GetInterfaceList", "C_GetInterface",
                 "C_GetSlotList", "C_OpenSession", "C_Login", "C_Finalize"]

        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "report.json"

            def judge(ledger, tolerate, ghost=0, offset=2, other_module=False,
                      dormant_pair=False, empty_module=False):
                rows = [{"names": [name], "calls": 2 if name == "C_GetSlotList" else 1,
                         "target": {"file_offset": 1},
                         "module": {"dev": [8, 1], "ino": 10}} for name in names]
                if tolerate:
                    rows[5].update(errors=1, rv_names={"259": "CKR_USER_TYPE_INVALID"})
                else:
                    for name in ("C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal"):
                        rows.append({"names": [name], "calls": 1,
                                     "target": {"file_offset": 1}})
                rows.extend([{"names": ["C_Initialize"], "calls": 0, "internal_calls": 3,
                              "target": {"file_offset": offset},
                              "module": {"dev": [8, 1], "ino": 11 if other_module else 10}},
                             {"names": ["C_Sign"], "calls": ghost, "internal_calls": 2,
                              "target": {"file_offset": 3}}])
                if dormant_pair:
                    rows.append({"names": ["C_Initialize"], "calls": 0,
                                 "target": {"file_offset": 4},
                                 "module": {"dev": [8, 1], "ino": 11}})
                if empty_module:
                    for row in rows:
                        row["module"] = {}
                path.write_text(json.dumps({"functions": rows}))
                return subprocess.run(["bash", "-c", command, "judge", str(path),
                                       ledger, str(int(tolerate))], cwd=ROOT,
                                      text=True, capture_output=True, timeout=15)

            for ledger, tolerate in ((full, False), (aborted, True)):
                with self.subTest(tolerate=tolerate):
                    ok = judge(ledger, tolerate)
                    self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
                    ghost = judge(ledger, tolerate, ghost=9)
                    self.assertNotEqual(ghost.returncode, 0, ghost.stdout)
                    self.assertIn("C_Sign totals 9, LEDGER says 0", ghost.stdout)
            for offset, other_module in ((None, False), (False, False), (-1, False),
                                         (2**64, False), (2, True)):
                with self.subTest(offset=offset, other_module=other_module):
                    result = judge(full, False, offset=offset, other_module=other_module)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("two probed offsets", result.stdout)
            for params in ({"other_module": True, "dormant_pair": True},
                           {"empty_module": True}):
                self.assertNotEqual(judge(full, False, **params).returncode, 0)
            for ledger in (full.replace(" slots=2", ""), full + " slots=2"):
                with self.subTest(ledger=ledger):
                    self.assertNotEqual(judge(ledger, False).returncode, 0)

    def test_certutil_requires_fixture_listing_and_positive_pinned_find(self):
        # Exercise the shipped cell judge, not a second predicate. A
        # diagnostic, a dry listing or internal/other-provider counts
        # cannot establish that this certutil child was observed.
        import runpy
        script = (ROOT / "scripts/fips-double-count-cell.sh").read_text()
        start = script.index("judge_certutil() {")
        end = script.index("\n}\n", start) + len("\n}\n")
        command = script[start:end] + '\njudge_certutil "$@"'
        good_listing = "< 0> rsa " + "1" * 40 + "   NSS FIPS DB:fips-cell-key\n"
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            module = folder / "fixture-provider"
            module.write_bytes(b"fixture module identity")
            info = runpy.run_path(str(ROOT / "scripts/mapped-provider-pin.py"))["pin"](module)
            owner = {field: info[field] for field in ("dev", "ino", "sha256")}
            doc = profile_with_row(names=["C_FindObjects"], calls=1, module=owner)
            row = doc["functions"][0]
            row["target"]["object"] = dict(owner)
            report, listing = folder / "report", folder / "listing"

            def judge(rows, stdout=good_listing):
                report.write_text(json.dumps({**doc, "functions": rows}))
                listing.write_text(stdout)
                return subprocess.run(["bash", "-c", command, "judge", str(report),
                                       str(listing), str(module)], cwd=ROOT, text=True,
                                      capture_output=True, timeout=15)

            ok = judge([row])
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            mismatched = {**owner, "sha256": "2" * 64}
            cases = [([], good_listing), ([dict(row, calls=0)], good_listing),
                     ([row], "certutil: diagnostic only\n"),
                     ([row], good_listing.replace("fips-cell-key", "another-key")),
                     ([dict(row, names=["C_Sign"])], good_listing),
                     ([dict(row, module={**owner, "ino": owner["ino"] + 1})], good_listing),
                     ([dict(row, module=mismatched)], good_listing),
                     ([dict(row, calls=0, internal_calls=12)], good_listing),
                     ([row, dict(row, target={**row["target"], "file_offset": 5800})],
                      good_listing)]
            for index, (rows, stdout) in enumerate(cases):
                with self.subTest(case=index):
                    result = judge(rows, stdout)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("1" * 40, result.stdout + result.stderr)

    def test_failed_cell_roundtrips_as_one_json_record(self):
        script = (ROOT / "scripts/fips-double-count-cell.sh").read_text()
        start = script.index("record() {")
        end = script.index("\n}\n", start) + len("\n}\n")
        command = ('set -eu; pass=0; fail=0; skip=0; RESULTS=$1; '
                   + script[start:end]
                   + '\nrecord fips-c-single false failed "$2"; test "$fail" = 1')
        detail = 'PASS\nFAIL: "skipped" + loader_discovery\t\\test'
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "results.jsonl"
            subprocess.run(["bash", "-c", command, "record", str(path), detail],
                           check=True, timeout=15, cwd=ROOT, capture_output=True)
            lines = path.read_text().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0]), {"cell": "fips-c-single",
                             "pass": False, "qualification": "failed", "detail": detail})

    def test_extra_observation_preserves_safe_source_counters_only(self):
        doc = self._nss_partial_document()
        evidence = doc["evidence"]
        evidence["gap_classes"]["observation"]["causes"] += ["skipped", "loader_discovery"]
        evidence["skipped"] = [{"name": "unknown", "reason": "null pointer"},
                               {"name": "/private/path", "reason": "UNEXPECTED_PRIVATE_TEXT"}]
        evidence["loader_discovery"] = {"hits": 5, "benign_hits": 4,
                                        "state_read_failures": 0,
                                        "dlopen_timing": {"unproven": 1,
                                                          "private": "UNEXPECTED_PRIVATE_TEXT"}}
        passed, detail = load_fips_internal_checks().judge_nss_completeness(doc)
        self.assertFalse(passed)
        self.assertIn("unrecognized_skip_rows=1", detail)
        self.assertIn("hits=5", detail)
        self.assertIn("benign_hits=4", detail)
        self.assertIn("dlopen_timing.unproven=1", detail)
        self.assertNotIn("UNEXPECTED_PRIVATE_TEXT", detail)
        self.assertNotIn("/private/path", detail)

    def test_complete_semantics_requires_explicit_empty_causes(self):
        helper = load_fips_internal_checks()
        for semantics in ({"status": "complete", "causes": ["unexpected_cause"]},
                          {"status": "complete"}, None):
            with self.subTest(semantics=semantics):
                doc = self._nss_partial_document()
                doc["evidence"]["gap_classes"]["semantics"] = semantics
                passed, detail = helper.judge_nss_completeness(doc)
                self.assertFalse(passed, detail)
                self.assertIn("semantics", detail)

    def test_nss_completeness_accepts_exactly_the_typed_partial(self):
        helper = load_fips_internal_checks()
        passed, detail = helper.judge_nss_completeness(
            self._nss_partial_document())
        self.assertTrue(passed, detail)
        self.assertEqual(detail, "PARTIAL with exactly the NSS typed gaps")

    def test_nss_completeness_mutants_each_fail(self):
        helper = load_fips_internal_checks()

        def mutate(change):
            document = self._nss_partial_document()
            change(document["evidence"])
            return document

        def complete(e):
            e["completeness"] = "COMPLETE"

        def extra_observation(e):
            e["gap_classes"]["observation"]["causes"].append("skipped")

        def extra_attribution(e):
            e["gap_classes"]["attribution"]["causes"].append("aliased")

        def lost_attribution(e):
            e["gap_classes"]["attribution"]["causes"].pop()

        def exact_observation(e):
            e["gap_classes"]["observation"]["status"] = "exact"

        def degraded(e):
            e["gap_classes"]["semantics"]["status"] = "degraded"

        def unsettled(e):
            e["gap_classes"]["settlement"] = "unproven"

        def open_calls(e):
            e["gap_classes"]["open_calls"] = 1

        def retired(e):
            e["coverage_retired_slots"] = 1

        def vendor(e):
            e["vendor_interfaces"] = 2

        def late(e):
            e["discovery"][0]["unobserved_windows"].append(
                {"reason": "late_discovery", "start_ns": 1, "end_ns": 3})

        def no_window(e):
            e["discovery"][0]["unobserved_windows"] = []

        def no_discovery(e):
            e["discovery"] = []

        for change in (complete, extra_observation, extra_attribution,
                       lost_attribution, exact_observation, degraded,
                       unsettled, open_calls, retired, vendor, late,
                       no_window, no_discovery):
            with self.subTest(mutant=change.__name__):
                passed, detail = helper.judge_nss_completeness(
                    mutate(change))
                self.assertFalse(passed, detail)

    def test_nss_completeness_cli_and_wiring(self):
        with tempfile.TemporaryDirectory(
                prefix="p11scope-fips-completeness-") as temporary:
            good = Path(temporary) / "good.json"
            good.write_text(json.dumps(self._nss_partial_document()),
                            encoding="utf-8")
            bad_document = self._nss_partial_document()
            bad_document["evidence"]["completeness"] = "COMPLETE"
            bad = Path(temporary) / "bad.json"
            bad.write_text(json.dumps(bad_document), encoding="utf-8")
            command = [sys.executable, "-I",
                       str(FIPS_INTERNAL_CHECKS_PATH), "--completeness"]
            positive = subprocess.run(command + [str(good)],
                                      capture_output=True, text=True,
                                      timeout=30)
            self.assertEqual(positive.returncode, 0, positive.stderr)
            self.assertTrue(positive.stdout.startswith("PASS"))
            negative = subprocess.run(command + [str(bad)],
                                      capture_output=True, text=True,
                                      timeout=30)
            self.assertEqual(negative.returncode, 1)
            self.assertTrue(negative.stdout.startswith("FAIL: "))
        script = (ROOT / "scripts" / "fips-double-count-cell.sh").read_text(
            encoding="utf-8")
        self.assertNotIn('"COMPLETE"', script)
        self.assertEqual(script.count("result=$(judge_driver_full "), 2)
        self.assertEqual(script.count("judge_driver \"$out\""), 0)
        self.assertIn("--completeness", script)

    def test_helper_cli_accepts_and_refuses_typed_documents(self):
        with tempfile.TemporaryDirectory(
                prefix="p11scope-fips-internal-checks-") as temporary:
            directory = Path(temporary)
            valid = directory / "valid.json"
            valid.write_text(
                json.dumps(self._producer_document()), encoding="utf-8")
            invalid = directory / "invalid.json"
            bad_document = self._producer_document(row_internal=1 << 64)
            invalid.write_text(json.dumps(bad_document), encoding="utf-8")
            command = [sys.executable, "-I", str(FIPS_INTERNAL_CHECKS_PATH),
                       "--judge"]
            positive = subprocess.run(
                command + [str(valid)], capture_output=True, text=True,
                timeout=30)
            self.assertEqual(positive.returncode, 0, positive.stderr)
            self.assertEqual(
                positive.stdout, "PASS (evidence boundary, internal=2)\n")
            self.assertEqual(positive.stderr, "")
            negative = subprocess.run(
                command + [str(invalid)], capture_output=True, text=True,
                timeout=30)
            self.assertEqual(negative.returncode, 1)
            self.assertTrue(
                negative.stdout.startswith(
                    "FAIL: capture evidence boundary: "),
                negative.stdout)
            self.assertIn("$.functions[0].internal_calls: want u64",
                          negative.stdout)
            self.assertEqual(negative.stderr, "")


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

    def test_product_enums_refuse_non_variants(self):
        # The product schema's closed vocabularies refuse
        # non-variants the pre-fix5 boundary accepted as free
        # strings (the old-vs-new enumeration's STRICTER class):
        # one subTest per node, each through the entry.
        stale_counter = {
            "discontinuity": False, "failure": "x", "generation": 1,
            "health": None, "mode": "timestamps",
            "read_window": {"finished_ns": 20, "started_ns": 10},
            "status": "stale",
        }

        def scope_filter(evidence):
            evidence["attach_backend"]["scope_filter"] = "x"

        def capture_reason(evidence):
            evidence["object_capture"]["reason"] = "x"

        def longest_stage(evidence):
            evidence["scheduling"]["longest_op"]["stage"] = "x"

        def pause(evidence):
            evidence["pause_refused"] = "x"

        def snapshot(evidence):
            evidence["snapshot_failure"] = "x"

        def counter_failure(evidence):
            evidence["counter_collection"] = dict(stale_counter)

        cases = (
            ("scope-filter", scope_filter),
            ("capture-reason", capture_reason),
            ("longest-stage", longest_stage),
            ("pause-refused", pause),
            ("snapshot-failure", snapshot),
            ("counter-failure", counter_failure),
        )
        for label, mutate in cases:
            with self.subTest(node=label):
                document = profile_doc()
                mutate(document["evidence"])
                with self.assertRaisesRegex(
                        AssertionError, "evidence-boundary: "):
                    CHECKER.require_typed_entry(document)

    def test_counter_mode_drives_row_latency_shape(self):
        # Product-schema conditional (document allOf): a timestamps
        # counter collection requires every function row to carry
        # the timestamps latency shape. The pre-fix5 boundary knew
        # latency_ns (optional on function_row) but had no such
        # conditional; the boundary enforces the product one.
        fresh_counter = {
            "discontinuity": False, "failure": None, "generation": 1,
            "health": {"contended": False, "saturated": False},
            "mode": "timestamps",
            "read_window": {"finished_ns": 20, "started_ns": 10},
            "status": "fresh",
        }
        document = profile_with_row()
        document["evidence"]["counter_collection"] = dict(fresh_counter)
        with self.assertRaisesRegex(AssertionError,
                                    "evidence-boundary: "):
            CHECKER.require_typed_entry(document)
        document["functions"][0]["latency_ns"] = {
            "approximate": False, "p50": None, "p95": None,
            "p99": None, "total": 10, "max": 10,
        }
        CHECKER.require_typed_entry(document)

    def test_malformed_latency_shapes_refuse_in_both_modes(self):
        # latency_ns keeps its exact shape whenever present: with
        # no counter collection (latency optional) and under
        # timestamps (latency required), malformed shapes refuse
        # and the valid shape accepts.
        valid = {"approximate": False, "p50": None, "p95": None,
                 "p99": None, "total": 10, "max": 10}

        def mutated(case):
            shape = dict(valid)
            if case == "extra-key":
                shape["zz_extra_probe"] = 1
            elif case == "missing-p50":
                del shape["p50"]
            elif case == "approximate-int":
                shape["approximate"] = 1
            elif case == "p50-bool":
                shape["p50"] = True
            elif case == "p50-negative":
                shape["p50"] = -1
            elif case == "total-str":
                shape["total"] = "10"
            return shape

        stamps = {
            "discontinuity": False, "failure": None, "generation": 1,
            "health": {"contended": False, "saturated": False},
            "mode": "timestamps",
            "read_window": {"finished_ns": 20, "started_ns": 10},
            "status": "fresh",
        }
        cases = ("extra-key", "missing-p50", "approximate-int",
                 "p50-bool", "p50-negative", "total-str")
        for mode in ("absent", "timestamps"):
            with self.subTest(mode=mode):
                document = profile_with_row()
                if mode == "timestamps":
                    document["evidence"]["counter_collection"] = dict(
                        stamps)
                document["functions"][0]["latency_ns"] = dict(valid)
                CHECKER.require_typed_entry(document)
                for case in cases:
                    with self.subTest(case=case):
                        bad = profile_with_row()
                        if mode == "timestamps":
                            bad["evidence"]["counter_collection"] = dict(
                                stamps)
                        bad["functions"][0]["latency_ns"] = mutated(case)
                        with self.assertRaisesRegex(
                                AssertionError, "evidence-boundary: "):
                            CHECKER.require_typed_entry(bad)

    def test_producer_nullable_rescan_calls_accepted(self):
        # The producer emits calls: Option<u64> (render.rs:
        # ExitRescanEntry, null when the count is unknown); the
        # pre-fix5 hand rule wrongly required non-null. The
        # boundary accepts the producer's null.
        document = profile_doc()
        document["evidence"].update(
            exit_rescan_processes=1, exit_rescan_calls=None,
            exit_rescan_list=[{
                "pid": 1, "start_time": 1, "executable": "x",
                "calls": None, "unscanned_mapping": False,
            }],
            exit_rescan_list_dropped=0)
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
    over = copy.deepcopy(base)
    over["evidence"]["slots"] = 1 << 64
    mutations.append(("over-u64-counter", over))
    if base["evidence"].get("discovery"):
        arity = copy.deepcopy(base)
        arity["evidence"]["discovery"][0]["dev"] = [8]
        mutations.append(("dev-arity", arity))
    if base.get("functions"):
        offset = copy.deepcopy(base)
        offset["functions"][0]["target"]["file_offset"] = 1 << 64
        mutations.append(("target-offset-over-u64", offset))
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


def _ceiling_base_document():
    """The widest real capture (v072 profile) grafted with real
    tuples plus valid carriers for ceiling paths no capture
    reaches; every per-path negative mutates one leaf of this doc."""
    by_name = dict(real_capture_documents())
    base = copy.deepcopy(by_name["v072-observed-profile"])
    donor = by_name["profile-some"]
    evidence = base["evidence"]
    evidence["interface_selection"]["tuples"] = copy.deepcopy(
        donor["evidence"]["interface_selection"]["tuples"])
    evidence["run_tree_handed_back"] = 0
    evidence["nest_suppressed"] = 0
    evidence["nest_untracked"] = 0
    evidence["learned_proof_gaps"] = 0
    evidence["deep_scan_selection"] = {
        "processes": 0, "deep_scanned": 0, "shape_covered": 0,
        "scan_cap": 0}
    hints = {"label": "STATIC HINT",
             "scope": "D-transitive depth=2 objects<=32 edges<=128 "
                      "exe-bytes<=1MiB capture-bytes<=64MiB "
                      "names<=255B verdicts<=1024",
             "links_provider": 0, "links_pkcs11_loader": 0,
             "no_static_link_within_scope": 0, "unknown": 0}
    evidence["module_unresolved_counted_slots"] = 0
    evidence["gap_exe_hints"] = dict(hints)
    evidence["target_exec_hints"] = dict(hints)
    evidence["gap_exit_mappings"] = {"mapped": 0, "unknown": 0}
    evidence["excluded_modules"] = [
        {"path": "/x", "dev": 8, "ino": 1, "processes": 1}]
    evidence["pin_omission_notes"] = [{
        "kind": "transient_pin_omission", "path": "/x", "dev": [8, 1],
        "ino": 1, "sha256": "b" * 64, "omitted_ns": 1,
        "rejoined_ns": 2, "settled_ns": 3, "duration_ns": 4,
        "module_entries_skipped_at_omission": 0,
        "module_entries_skipped_at_settle": 0,
        "module_history_skips_at_omission": 0,
        "module_history_skips_at_settle": 0,
        "module_refused_at_omission": False,
        "module_refused_at_settle": False,
        "module_lowered_at_omission": False,
        "module_lowered_at_settle": False}]
    evidence["manifest_object_fallbacks"] = [{
        "manifest": 0, "object": 0, "reason": "open_stale",
        "replacement": dict(IDENTITY)}]
    evidence["interface_selection"]["providers"] = [
        {"module": 0, "coverage": "observed"}]
    for row in base["functions"]:
        row["internal_calls"] = 0
    base["layer_totals"]["internal"] = {"calls": 0}
    return base


def _set_ceiling_leaf(document, path, value):
    """Set the first value at a ceiling path (carriers present)."""
    node = document
    rendered = "$"
    steps = list(path)
    while len(steps) > 1:
        step = steps.pop(0)
        if step == "[]":
            node = node[0]
            rendered += "[0]"
        elif step == "{}":
            key = sorted(node)[0]
            node = node[key]
            rendered += f".{key}"
        else:
            node = node[step]
            rendered += f".{step}"
    leaf = steps[0]
    if leaf == "[]":
        node[0] = value
        rendered += "[0]"
    elif leaf == "{}":
        key = sorted(node)[0]
        node[key] = value
        rendered += f".{key}"
    else:
        node[leaf] = value
        rendered += f".{leaf}"
    return rendered


class CeilingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = _ceiling_base_document()

    def test_ceiling_base_document_passes(self):
        self.assertTrue(self.base["functions"])
        for row in self.base["functions"]:
            self.assertEqual(row["internal_calls"], 0)
        self.assertEqual(self.base["layer_totals"]["internal"]["calls"], 0)
        self.assertIsNone(
            CHECKER.require_typed_entry(copy.deepcopy(self.base)))

    def test_every_ceiling_path_refuses_overflow(self):
        self.assertEqual(len(CHECKER._U64_CEILING_PATHS), 221)
        for path in CHECKER._U64_CEILING_PATHS:
            bad = copy.deepcopy(self.base)
            rendered = _set_ceiling_leaf(bad, path, 1 << 64)
            with self.subTest(path=rendered):
                with self.assertRaisesRegex(
                        AssertionError, "evidence-boundary: "):
                    CHECKER.require_typed_entry(bad)

    def test_ceiling_mutant_flips_schema_owned_overflows(self):
        module = load_checker("check_capture_evidence_ceilings")
        internal_total = ("layer_totals", "internal", "calls")
        with mutant_tables(module, _U64_CEILING_PATHS=()):
            for path in CHECKER._U64_CEILING_PATHS:
                bad = copy.deepcopy(self.base)
                rendered = _set_ceiling_leaf(bad, path, 1 << 64)
                with self.subTest(path=rendered):
                    if path == internal_total:
                        # The layer-total overlay owns that maximum too;
                        # emptying the ceiling table must not weaken it.
                        with self.assertRaisesRegex(
                                AssertionError, "evidence-boundary: "):
                            module.require_typed_entry(bad)
                    else:
                        self.assertIsNone(
                            module.require_typed_entry(bad))

    def test_ceiling_nullable_paths_keep_nulls(self):
        paths = (
            ("evidence", "attach_gap_ms"),
            ("evidence", "handoff_child_pid"),
            ("evidence", "scheduling", "phase_mono_ns",
             "attach_mono_ns"),
            ("evidence", "scheduling", "longest_op",
             "duration_ms"),
            ("evidence", "scheduling", "resource", "start",
             "rss_kb"),
            ("evidence", "scheduling", "newcomer_queue",
             "max_admitted_age_ms"),
            ("evidence", "scheduling", "inter_drain_gap",
             "max_ms"),
        )
        for path in paths:
            self.assertIn(path, CHECKER._U64_CEILING_PATHS)
            nulled = copy.deepcopy(self.base)
            rendered = _set_ceiling_leaf(nulled, path, None)
            with self.subTest(path=rendered):
                self.assertIsNone(
                    CHECKER.require_typed_entry(nulled))


# Unbounded product integers enforced by structural overlays rather
# than the ceiling table (function target/ordinal identities).
STRUCTURALLY_COVERED = (
    ("functions", "[]", "target", "object", "dev", "[]"),
    ("functions", "[]", "target", "object", "ino"),
    ("functions", "[]", "target", "file_offset"),
    ("functions", "[]", "ordinals", "[]", "table_file_offset"),
)

# Ceiling rows whose producer surface is deliberately absent from the
# machine schema. docs/schema/observed-profile-v3.md states that even
# logical/forwarding layer_totals are prose-only there; the closed
# layer-totals overlay is their structural authority. These rows are
# exact and complete: another unresolved table path fails the inventory.
OVERLAY_ONLY_CEILING_PATHS = (
    ("layer_totals", "internal", "calls"),
)

# Unbounded product integers enforced nowhere: must stay empty. A new
# row here needs an owner-approved reason, not a silent pass.
EXCUSED_UNBOUNDED = ()


def _product_unbounded_integers(schema):
    """Every instance-integer node without a maximum, as path tuples."""
    found = []

    def resolve(reference):
        node = schema
        for part in reference[2:].split("/"):
            node = node[int(part) if isinstance(node, list) else part]
        return node

    def walk(node, path, depth):
        assert depth < 20, path
        if (isinstance(node, dict) and "$ref" in node
                and len(node) == 1):
            walk(resolve(node["$ref"]), path, depth + 1)
            return
        if not isinstance(node, dict):
            return
        kind = node.get("type")
        if kind == "integer" or (
                isinstance(kind, list) and "integer" in kind):
            if "maximum" not in node:
                found.append(tuple(path))
            return
        for key, sub in node.get("properties", {}).items():
            walk(sub, path + [key], depth + 1)
        if isinstance(node.get("items"), dict):
            walk(node["items"], path + ["[]"], depth + 1)
        if isinstance(node.get("additionalProperties"), dict):
            walk(node["additionalProperties"], path + ["{}"],
                 depth + 1)
        for branch in (list(node.get("oneOf", []))
                       + list(node.get("anyOf", []))
                       + list(node.get("allOf", []))):
            walk(branch, path, depth + 1)
        for key in ("if", "then", "else", "not", "contains"):
            if isinstance(node.get(key), dict):
                walk(node[key], path, depth + 1)

    walk(schema, [], 0)
    return found


def _expand_table_path(schema, path):
    """Table paths with {} expanded to the node's property names."""
    expanded = [()]

    def resolve(reference):
        node = schema
        for part in reference[2:].split("/"):
            node = node[int(part) if isinstance(node, list) else part]
        return node

    def descend(node, steps):
        if isinstance(node, dict) and "$ref" in node \
                and len(node) == 1:
            node = resolve(node["$ref"])
        if not steps:
            yield ()
            return
        step, rest = steps[0], steps[1:]
        if step == "[]":
            items = node.get("items") if isinstance(node, dict) \
                else None
            if isinstance(items, dict):
                for tail in descend(items, rest):
                    yield ("[]",) + tail
        elif step == "{}":
            props = node.get("properties") if isinstance(node, dict) \
                else None
            if isinstance(props, dict):
                for name, sub in props.items():
                    for tail in descend(sub, rest):
                        yield (name,) + tail
        elif isinstance(node, dict):
            props = node.get("properties", {})
            if step in props:
                for tail in descend(props[step], rest):
                    yield (step,) + tail

    return [prefix + tail for prefix in expanded
            for tail in descend(schema, list(path))]


class CeilingInventoryTests(unittest.TestCase):
    def test_ceiling_table_is_shaped(self):
        paths = CHECKER._U64_CEILING_PATHS
        self.assertEqual(len(paths), 221)
        self.assertEqual(len(set(paths)), 221)
        for path in paths:
            self.assertIsInstance(path, tuple)
            self.assertTrue(path)
            for step in path:
                self.assertIsInstance(step, str)
                self.assertTrue(step)

    def test_table_covers_every_unbounded_product_integer(self):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        uncovered = set(_product_unbounded_integers(schema))
        for path in CHECKER._U64_CEILING_PATHS:
            for concrete in _expand_table_path(schema, path):
                uncovered.discard(concrete)
        for path in STRUCTURALLY_COVERED:
            uncovered.discard(path)
        for path in EXCUSED_UNBOUNDED:
            uncovered.discard(path)
        self.assertEqual(uncovered, set())
        self.assertEqual(EXCUSED_UNBOUNDED, ())

    def test_every_table_path_hits_an_unbounded_product_integer(self):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        unbounded = set(_product_unbounded_integers(schema))
        paths = set(CHECKER._U64_CEILING_PATHS)
        overlay_only = set(OVERLAY_ONLY_CEILING_PATHS)
        self.assertEqual(
            len(overlay_only), len(OVERLAY_ONLY_CEILING_PATHS))
        self.assertTrue(
            overlay_only <= paths,
            "the exact overlay-only ceiling rows must be present")
        for path in CHECKER._U64_CEILING_PATHS:
            with self.subTest(path=path):
                concrete = _expand_table_path(schema, path)
                if path in overlay_only:
                    self.assertEqual(
                        concrete, [],
                        f"{path} unexpectedly entered the machine schema")
                    continue
                self.assertTrue(
                    concrete, f"{path} resolves nowhere")
                for resolved in concrete:
                    self.assertIn(
                        resolved, unbounded,
                        f"{path} is not an unbounded product integer")


def _corpus_scan_ms_over():
    document = profile_doc()
    document["evidence"]["scan_ms"] = 1 << 64
    return document


def _corpus_table_entries_over():
    document = profile_doc()
    document["evidence"]["table_entries"] = 1 << 64
    return document


# Committed refusal corpus: every case was refused by the pre-fix5
# typed boundary and must stay refused — through the entry and
# through both real lanes.
REFUSAL_CORPUS = (
    ("target-dev-one-item",
     lambda: _target_with(
         object={"dev": [8], "ino": 1, "sha256": None})),
    ("target-ino-over-u64",
     lambda: _target_with(
         object={"dev": [8, 1], "ino": 1 << 64, "sha256": None})),
    ("target-file-offset-over-u64",
     lambda: _target_with(file_offset=1 << 64)),
    ("ordinal-table-offset-over-u64",
     lambda: _ordinals_with({"table_file_offset": 1 << 64,
                             "ordinal": 1})),
    ("function-row-extra-key",
     lambda: _row_with(zz_unknown=1)),
    ("scan-ms-over-u64", _corpus_scan_ms_over),
    ("table-entries-over-u64", _corpus_table_entries_over),
    ("discovery-interfaces-string",
     lambda: _discovery_row_with(interfaces="x")),
    ("discovery-missing-tables",
     lambda: _discovery_row_missing("tables")),
    ("discovery-tables-string",
     lambda: _discovery_row_with(tables="x")),
    ("object-missing-path",
     lambda: _object_missing("path")),
    ("object-missing-sources",
     lambda: _object_missing("sources")),
)


class RefusalCorpusTests(unittest.TestCase):
    def test_corpus_refuses_through_the_entry(self):
        self.assertEqual(len(REFUSAL_CORPUS), 12)
        for label, build in REFUSAL_CORPUS:
            with self.subTest(case=label):
                with self.assertRaisesRegex(
                        AssertionError, "evidence-boundary: "):
                    CHECKER.require_typed_entry(build())

    def test_corpus_refuses_through_canary_and_induced(self):
        for label, build in REFUSAL_CORPUS:
            for entry in ("validate_canary", "validate_induced"):
                with self.subTest(case=label, entry=entry):
                    with self.assertRaisesRegex(
                            AssertionError, "evidence-boundary: "):
                        call_entry(CHECKER, entry, build())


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
                        self.assertIsNone(
                            self.module.require_typed_entry(build()))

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

    def test_allow_list_mutants_flip_their_positives(self):
        table = self.module._BOUNDARY_ADDITIVE

        def drop(row, *forms):
            key, allowed, fragment, required, reason = row
            return (key, tuple(f for f in allowed if f not in forms),
                    fragment, required, reason)

        without_sizing = tuple(
            drop(row, "live", "terminal") if row[0] == "slot_sizing"
            else row for row in table)
        with mutant_tables(self.module,
                            _BOUNDARY_ADDITIVE=without_sizing):
            with self.assertRaisesRegex(AssertionError,
                                        "evidence-boundary: "):
                self.module.require_typed_entry(_sized_live())
        without_terminal = tuple(
            drop(row, "terminal") for row in table)
        with mutant_tables(self.module,
                            _BOUNDARY_ADDITIVE=without_terminal):
            with self.assertRaisesRegex(AssertionError,
                                        "evidence-boundary: "):
                self.module.require_typed_entry(
                    terminal_evidence())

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
            for index, build in enumerate(builds):
                with self.subTest(form=form, negative=index):
                    with self.assertRaisesRegex(
                            AssertionError, "evidence-boundary: "):
                        self.module.require_typed_entry(build())
                    setattr(self.module, form,
                            lambda document: None)
                    try:
                        self.assertIsNone(
                            self.module.require_typed_entry(build()))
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

class PinTests(unittest.TestCase):
    def test_mutation_tests_assert_through_the_entry_point(self):
        # Every mutant proof in the proof classes asserts at least
        # once and calls require_typed_entry at least once: a
        # no-op mutant test (the vacuous form-mutant class) fails
        # here instead of passing silently. The pin lives outside
        # the proof classes: it enforces the rule, so it cannot be
        # one of the proofs it scans (its own bare reference to the
        # entry is not a Call and must not satisfy the pin).
        self.assertTrue(callable(CHECKER.require_typed_entry))
        tree = ast.parse(
            Path(__file__).read_text(encoding="utf-8"))
        methods = {}
        for node in tree.body:
            if (isinstance(node, ast.ClassDef)
                    and node.name in MUTATION_PROOF_CLASSES):
                for item in node.body:
                    if (isinstance(item, ast.FunctionDef)
                            and item.name.startswith("test_")):
                        methods[item.name] = item
        self.assertTrue(methods)
        for name, method in sorted(methods.items()):
            with self.subTest(test=name):
                asserts = sum(
                    1 for node in ast.walk(method)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr.startswith("assert"))
                entries = sum(
                    1 for node in ast.walk(method)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "require_typed_entry")
                self.assertGreaterEqual(
                    asserts, 1, f"{name} asserts nothing")
                self.assertGreaterEqual(
                    entries, 1,
                    f"{name} never calls require_typed_entry")


if __name__ == "__main__":
    unittest.main()
