#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The stdlib JSON Schema evaluator of scripts/json_schema.py.

Run: python3 -I tests/python/test_json_schema.py -v
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import json_schema  # noqa: E402


class JsonSchemaConformanceTests(unittest.TestCase):
    """Compact conformance matrix for the stdlib schema evaluator.

    Covers every keyword the shipped schemas use (plus strict mode and the
    draft-07 $ref-sibling rule). Each row is (name, schema, instance,
    strict, expect_pass).
    """

    CASES = [
        ("type-string-pass", {"type": "string"}, "x", False, True),
        ("type-string-fail", {"type": "string"}, 1, False, False),
        ("type-integer-pass", {"type": "integer"}, 3, False, True),
        ("type-integer-bool-fail", {"type": "integer"}, True, False, False),
        ("type-boolean-bool-pass", {"type": "boolean"}, False, False, True),
        ("type-boolean-int-fail", {"type": "boolean"}, 1, False, False),
        ("type-null-pass", {"type": "null"}, None, False, True),
        ("type-null-fail", {"type": "null"}, 0, False, False),
        ("type-object-pass", {"type": "object"}, {"a": 1}, False, True),
        ("type-array-pass", {"type": "array"}, [1], False, True),
        ("required-pass", {"required": ["a"]}, {"a": 1, "b": 2}, False, True),
        ("required-fail", {"required": ["a"]}, {"b": 2}, False, False),
        ("properties-pass", {"properties": {"a": {"type": "integer"}}}, {"a": 1}, False, True),
        ("properties-fail", {"properties": {"a": {"type": "integer"}}}, {"a": "x"}, False, False),
        ("pattern-pass", {"patternProperties": {"^x-": {"type": "integer"}}}, {"x-a": 1}, False, True),
        ("pattern-fail", {"patternProperties": {"^x-": {"type": "integer"}}}, {"x-a": "s"}, False, False),
        ("pattern-nomatch", {"patternProperties": {"^x-": {"type": "integer"}}}, {"y": "s"}, False, True),
        ("additional-true", {"properties": {"a": {}}, "additionalProperties": True}, {"a": 1, "b": 2}, False, True),
        ("additional-false", {"properties": {"a": {}}, "additionalProperties": False}, {"a": 1, "b": 2}, False, False),
        ("additional-dict", {"properties": {"a": {}}, "additionalProperties": {"type": "integer"}}, {"a": 1, "b": "x"}, False, False),
        ("pattern-str-pass", {"pattern": "^[a-f0-9]+$"}, "ab12", False, True),
        ("pattern-str-fail", {"pattern": "^[a-f0-9]+$"}, "zz", False, False),
        ("pattern-null-pass", {"type": ["null", "string"], "pattern": "^a+$"}, None, False, True),
        ("minimum-null-pass", {"type": ["integer", "null"], "minimum": 0}, None, False, True),
        ("const-pass", {"const": "v1"}, "v1", False, True),
        ("const-fail", {"const": "v1"}, "v2", False, False),
        ("const-type-strict", {"const": 1}, True, False, False),
        ("enum-pass", {"enum": ["a", "b"]}, "b", False, True),
        ("enum-fail", {"enum": ["a", "b"]}, "c", False, False),
        ("minimum-pass", {"minimum": 2}, 2, False, True),
        ("minimum-fail", {"minimum": 2}, 1, False, False),
        ("maximum-fail", {"maximum": 2}, 3, False, False),
        ("minLength-fail", {"minLength": 2}, "x", False, False),
        ("maxLength-fail", {"maxLength": 2}, "xyz", False, False),
        ("items-pass", {"items": {"type": "integer"}}, [1, 2], False, True),
        ("items-fail", {"items": {"type": "integer"}}, [1, "x"], False, False),
        ("prefixItems-pass", {"prefixItems": [{"type": "integer"}]}, [1, "x"], False, True),
        ("prefixItems-fail", {"prefixItems": [{"type": "integer"}]}, ["x"], False, False),
        ("additionalItems-fail", {"prefixItems": [{"type": "integer"}], "additionalItems": {"type": "integer"}}, [1, "x"], False, False),
        ("dependentRequired-pass", {"dependentRequired": {"a": ["b"]}}, {"a": 1, "b": 2}, False, True),
        ("dependentRequired-fail", {"dependentRequired": {"a": ["b"]}}, {"a": 1}, False, False),
        ("contains-pass", {"contains": {"type": "integer"}}, ["x", 1], False, True),
        ("contains-fail", {"contains": {"type": "integer"}}, ["x"], False, False),
        ("exclusiveMinimum-fail", {"exclusiveMinimum": 2}, 2, False, False),
        ("multipleOf-fail", {"multipleOf": 2}, 3, False, False),
        ("uniqueItems-pass", {"uniqueItems": True}, [1, 2], False, True),
        ("uniqueItems-fail", {"uniqueItems": True}, [1, 1], False, False),
        ("allOf-pass", {"allOf": [{"type": "integer"}, {"minimum": 2}]}, 3, False, True),
        ("allOf-fail", {"allOf": [{"type": "integer"}, {"minimum": 2}]}, 1, False, False),
        ("anyOf-pass", {"anyOf": [{"type": "integer"}, {"type": "string"}]}, "x", False, True),
        ("anyOf-fail", {"anyOf": [{"type": "integer"}, {"type": "string"}]}, None, False, False),
        ("oneOf-pass", {"oneOf": [{"type": "integer"}, {"minimum": 5}]}, 3, False, True),
        ("oneOf-fail", {"oneOf": [{"type": "integer"}, {"minimum": 5}]}, 7, False, False),
        ("not-pass", {"not": {"type": "string"}}, 1, False, True),
        ("not-fail", {"not": {"type": "string"}}, "x", False, False),
        ("if-then-pass", {"if": {"properties": {"k": {"const": 1}}}, "then": {"required": ["v"]}}, {"k": 1, "v": 2}, False, True),
        ("if-then-fail", {"if": {"properties": {"k": {"const": 1}}}, "then": {"required": ["v"]}}, {"k": 1}, False, False),
        ("if-nomatch-skip", {"if": {"properties": {"k": {"const": 1}}}, "then": {"required": ["v"]}}, {"k": 2}, False, True),
        ("if-else-fail", {"if": {"properties": {"k": {"const": 1}}}, "else": {"required": ["v"]}}, {"k": 2}, False, False),
        ("ref-local", {"$defs": {"x": {"type": "integer"}}, "$ref": "#/$defs/x"}, 4, False, True),
        ("ref-local-fail", {"$defs": {"x": {"type": "integer"}}, "$ref": "#/$defs/x"}, "x", False, False),
        ("propertyNames-pass", {"propertyNames": {"enum": ["a"]}}, {"a": 1}, False, True),
        ("propertyNames-fail", {"propertyNames": {"enum": ["a"]}}, {"b": 1}, False, False),
        ("format-datetime-pass", {"format": "date-time"}, "2026-01-01T00:00:00Z", False, True),
        ("format-datetime-fail", {"format": "date-time"}, "not-a-date", False, False),
        ("format-unknown-ignored", {"format": "idn-email"}, "anything", False, True),
        ("strict-extra-fail", {"properties": {"a": {}}}, {"a": 1, "b": 2}, True, False),
        ("strict-extra-pass-nonstrict", {"properties": {"a": {}}}, {"a": 1, "b": 2}, False, True),
        ("strict-respects-explicit", {"properties": {"a": {}}, "additionalProperties": True}, {"a": 1, "b": 2}, True, True),
        ("strict-combinator-open", {"anyOf": [{"type": "object"}]}, {"a": 1}, True, True),
        ("ref-sibling-ignored", {"$ref": "#/$defs/x", "type": "string", "$defs": {"x": {"type": "integer"}}}, 5, False, True),
    ]

    def test_conformance_matrix(self):
        validate = json_schema.validate
        for name, schema, instance, strict, expect_pass in self.CASES:
            with self.subTest(name=name):
                errors = validate(instance, schema, Path("conformance.json"), strict=strict)
                self.assertEqual(errors == [], expect_pass, errors[:1])

    def test_rejects_unsupported_keywords(self):
        validate = json_schema.validate
        with self.assertRaises(json_schema.SchemaError):
            validate({}, {"$dynamicRef": "#x"}, Path("conformance.json"))


if __name__ == "__main__":
    unittest.main()
