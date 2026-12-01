#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Nullable-pairs schema validation: real serializer output, real validator.

Rust tests serialize None/Some document pairs through the production
serializers into tests/fixtures/nullable-pairs/ (freshness is asserted
by the emitting tests; re-bless with BLESS=1). This suite validates
every pair with the real JSON Schema 2020-12 validator from
scripts/json_schema.py (shared with the upgrade gates), so a schema
clause that rejects producer output fails here. A registry maps every
schema file under docs/schema to its covering documents; a schema
with no document type fails the guard, as does an unregistered file.

Run: python3 -I tests/python/test_nullable_pairs.py -v
"""

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests/fixtures/nullable-pairs"


def load_validation():
    spec = importlib.util.spec_from_file_location(
        "upgrade_artifact_validation_under_test",
        ROOT / "scripts/upgrade_artifact_validation.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Every schema file under docs/schema, mapped to coverage. "pairs"
# files name the fixture documents validated against them ("section"
# entries validate object-observations sections through the version
# dispatch); "out" files are explicitly outside this class with a
# reason. The guard test fails on any unlisted file.
SCHEMA_COVERAGE = {
    "inventory-v1.schema.json": ("pairs", [
        "inventory-none.json",
        "inventory-some.json",
        "inventory-scan.json",
    ]),
    "inventory-diff-v1.schema.json": ("pairs", [
        "inventory-diff-none.json",
        "inventory-diff-some.json",
        "inventory-diff-mixed.json",
        "inventory-diff-mixed-reversed.json",
        "inventory-diff-old.json",
        "inventory-diff-legacy-coverage.json",
    ]),
    "observed-profile-v3.schema.json": ("pairs", [
        "profile-none.json",
        "profile-some.json",
        "profile-stale.json",
        "profile-legacy.json",
        "metrics-none.json",
        "metrics-some.json",
        "metrics-stale.json",
        "metrics-legacy.json",
    ]),
    "inventory-v1-object-observations.schema.json": ("sections", [1]),
    **{f"inventory-v1-object-observations-v{v}.schema.json": ("sections", [v])
       for v in range(2, 10)},
    "bom-1.6.schema.json": (
        "out", "vendored upstream CycloneDX; must never mutate"),
    "jsf-0.82.schema.json": (
        "out", "vendored upstream CycloneDX sibling"),
    "spdx.schema.json": (
        "out", "vendored upstream CycloneDX sibling"),
}

# Real captures validated as bonus coverage for shapes the pairs cannot
# build (attach-private unbound rows, rich evidence, cgroup scope).
# inventory-with-crypto.json and scan-current.json predate the required
# caller_metadata key and stay out for that era reason.
BONUS_INVENTORY_FIXTURES = [
    "tests/fixtures/upgrade/valid-inventory.json",
    "tests/fixtures/upgrade/v071-inventory-native.json",
    "tests/fixtures/upgrade/v071-inventory-churn.json",
    "tests/fixtures/upgrade/v071-inventory-keyops.json",
    "tests/fixtures/upgrade/v071-inventory-scan.json",
    "tests/fixtures/upgrade/v072-inventory-churn.json",
]
BONUS_PROFILE_FIXTURES = [
    "tests/fixtures/upgrade/v071-observed-profile.json",
    "tests/fixtures/upgrade/v071-observed-metrics.json",
    "tests/fixtures/upgrade/v072-observed-profile.json",
    "tests/fixtures/upgrade/v072-observed-metrics.json",
    "tests/fixtures/upgrade/v071-observed-profile-signer.json",
]


# Object-observations section fixtures per version, derived from the
# versioned schema files (never a hand list): every
# inventory-v1-object-observations[-vN].schema.json demands its
# None/Some pair, content-selected by the production renderer. v8 is
# the provider section with its own pair names.
def oo_schema_versions():
    """(version, schema filename) for every versioned OO schema file."""
    found = []
    for path in sorted((ROOT / "docs/schema").glob(
            "inventory-v1-object-observations*.schema.json")):
        name = path.name
        if name == "inventory-v1-object-observations.schema.json":
            found.append((1, name))
            continue
        stem = name.removeprefix(
            "inventory-v1-object-observations-v").removesuffix(".schema.json")
        if stem.isdigit():
            found.append((int(stem), name))
    return found


def oo_pair_names(version):
    """Required pair fixture names for one section version."""
    if version == 8:
        return ["oo-v8-provider-none.json", "oo-v8-provider-some.json"]
    return [f"oo-v{version}-none.json", f"oo-v{version}-some.json"]


# Envelope subsections the snapshot/ledger path emits (see
# evidence_envelope + with_counter_snapshot/with_legacy_snapshot/
# with_selected_detail): each must appear in at least one profile
# and one metrics fixture, or schema regressions inside it stay
# green. Fault-specific evidence keys outside this path are covered
# by the mutation sweep's required-add mutations instead.
ENVELOPE_SUBSECTIONS = [
    "counter_collection",
    "legacy_collection",
    "selected_detail",
]


class NullablePairsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validation = load_validation()
        cls.json_schema = cls.validation.json_schema

    def schema_path(self, filename):
        return ROOT / "docs/schema" / filename

    def validate_strict(self, document, filename):
        schema_file = self.schema_path(filename)
        schema = json.loads(schema_file.read_text(encoding="utf-8"))
        return self.json_schema.validate(
            document, schema, schema_file, strict=True)

    def test_every_schema_file_has_document_types(self):
        # Guard (c): no schema file without a document type, no
        # unregistered file, no stale registry entry.
        files = sorted(
            path.relative_to(ROOT / "docs/schema").as_posix()
            for path in (ROOT / "docs/schema").rglob("*.schema.json"))
        self.assertEqual(set(files), set(SCHEMA_COVERAGE))
        for filename, (status, detail) in SCHEMA_COVERAGE.items():
            with self.subTest(schema=filename):
                self.assertIn(status, ("pairs", "sections", "out"))
                if status == "out":
                    self.assertTrue(detail)
                else:
                    self.assertTrue(detail)

    def test_inventory_pairs_validate(self):
        for name in SCHEMA_COVERAGE["inventory-v1.schema.json"][1]:
            with self.subTest(fixture=name):
                document = json.loads((FIXTURES / name).read_text())
                self.assertEqual(
                    self.validate_strict(document, "inventory-v1.schema.json"),
                    [])

    def test_inventory_diff_pairs_validate(self):
        for name in SCHEMA_COVERAGE["inventory-diff-v1.schema.json"][1]:
            with self.subTest(fixture=name):
                document = json.loads((FIXTURES / name).read_text())
                self.assertEqual(
                    self.validate_strict(
                        document, "inventory-diff-v1.schema.json"),
                    [])

    def validate_relaxed(self, document, filename):
        # The profile schema is a consumer aid, never held to
        # key-exhaustiveness (the product emits undeclared capture
        # keys such as start/end today); the nullable/omitted class
        # enforced here behaves identically in both modes.
        schema_file = self.schema_path(filename)
        schema = json.loads(schema_file.read_text(encoding="utf-8"))
        return self.json_schema.validate(
            document, schema, schema_file, strict=False)

    def test_profile_and_metrics_pairs_validate(self):
        for name in SCHEMA_COVERAGE["observed-profile-v3.schema.json"][1]:
            with self.subTest(fixture=name):
                document = json.loads((FIXTURES / name).read_text())
                self.assertEqual(
                    self.validate_relaxed(
                        document, "observed-profile-v3.schema.json"),
                    [])

    def test_real_inventory_fixtures_validate(self):
        for name in BONUS_INVENTORY_FIXTURES:
            with self.subTest(fixture=name):
                document = json.loads((ROOT / name).read_text())
                self.assertEqual(
                    self.validate_strict(document, "inventory-v1.schema.json"),
                    [])

    def test_real_profile_fixtures_validate(self):
        for name in BONUS_PROFILE_FIXTURES:
            with self.subTest(fixture=name):
                document = json.loads((ROOT / name).read_text())
                self.assertEqual(
                    self.validate_relaxed(
                        document, "observed-profile-v3.schema.json"),
                    [])

    def test_v8_provider_info_def_matches_inventory_rows(self):
        # The v8 file's unreferenced provider_info definition documents
        # modules[].provider_info; every provider_info object the
        # inventory pairs emit must validate against that def node.
        schema_file = self.schema_path(
            "inventory-v1-object-observations-v8.schema.json")
        node = json.loads(schema_file.read_text(encoding="utf-8"))["$defs"][
            "provider_info"]
        checked = 0
        for name in SCHEMA_COVERAGE["inventory-v1.schema.json"][1]:
            document = json.loads((FIXTURES / name).read_text())
            for module in document["modules"]:
                if "provider_info" not in module:
                    continue
                with self.subTest(fixture=name):
                    self.assertEqual(
                        self.json_schema.validate(
                            module["provider_info"], node, schema_file,
                            strict=True),
                        [])
                    checked += 1
        self.assertGreater(checked, 0)

    def test_object_observation_sections_validate(self):
        versions = oo_schema_versions()
        self.assertGreaterEqual(len(versions), 9)
        for version, filename in versions:
            for name in oo_pair_names(version):
                with self.subTest(fixture=name):
                    section = json.loads((FIXTURES / name).read_text())
                    self.assertEqual(
                        section.get("version"), version,
                        f"{name} must content-select version {version}")
                    if version == 8:
                        errors = self.validate_strict(section, filename)
                    else:
                        errors = (
                            self.validation.object_observations_schema_errors(
                                section))
                    self.assertEqual(errors, [])

    def test_envelope_subsections_are_exercised(self):
        # Guard: every envelope subsection appears in at least one
        # profile and one metrics fixture. A subsection the fixtures
        # never carry is a subsection whose schema regressions stay
        # green.
        lanes = {"profile": [], "metrics": []}
        for name in SCHEMA_COVERAGE["observed-profile-v3.schema.json"][1]:
            lane = "profile" if name.startswith("profile-") else "metrics"
            document = json.loads((FIXTURES / name).read_text())
            lanes[lane].append(
                set(document.get("evidence", {}).keys()))
        for lane, key_sets in lanes.items():
            for subsection in ENVELOPE_SUBSECTIONS:
                with self.subTest(lane=lane, subsection=subsection):
                    self.assertTrue(
                        any(subsection in keys for keys in key_sets),
                        f"{subsection} never exercised in {lane} fixtures")


if __name__ == "__main__":
    unittest.main()
