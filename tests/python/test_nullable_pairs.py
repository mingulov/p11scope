#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Nullable-pairs schema validation: real serializer output, real validator.

Rust tests serialize None/Some document pairs through the production
serializers into tests/fixtures/nullable-pairs/ (freshness is asserted
by the emitting tests; re-bless with BLESS=1). This suite validates
every pair with the real JSON Schema 2020-12 validator from
scripts/json_schema.py, so a schema
clause that rejects producer output fails here. A registry maps every
schema file under docs/schema to its covering documents; a schema
with no document type fails the guard, as does an unregistered file.

Run: python3 -I tests/python/test_nullable_pairs.py -v
"""

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import json_schema  # noqa: E402

FIXTURES = ROOT / "tests/fixtures/nullable-pairs"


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
        "../inventory-diff/scan-current.json",
        "../cbom/inventory-with-crypto.json",
    ]),
    "inventory-diff-v1.schema.json": ("pairs", [
        "inventory-diff-none.json",
        "inventory-diff-some.json",
        "inventory-diff-mixed.json",
        "inventory-diff-mixed-reversed.json",
        "inventory-diff-legacy-coverage.json",
    ]),
    "observed-profile-v3.schema.json": ("pairs", [
        "profile-none.json",
        "profile-some.json",
        "profile-legacy.json",
        "metrics-none.json",
        "metrics-some.json",
        "metrics-stale.json",
        "metrics-k0-latency.json",
        "metrics-k0-refused.json",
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


# Lane truth (CLI/policy/run): counter and selected-detail captures
# serialize as the metrics lane with aggregate-only privacy; the
# profile lane carries legacy reads only, never a counter snapshot
# or a ledger. Profile rows are always latency-mode (legacy reads).
PROFILE_EVENT_PRIVACY = ("allowlisted", "unsafe-unvalidated-metadata")

# Envelope subsections with the real producer route that emits them
# and the lane whose fixtures must exercise them: metrics counter
# snapshots (fresh/stale per mode), legacy snapshots (failed reads
# with gaps), and K0 ledgers (selection on every attempt,
# aggregate/detail on a clean close). Subsections no current
# producer emits (lineage, populated event rows) are schema
# questions, never faked fixtures.
METRICS_SUBSECTIONS = [
    "counter_collection",
    "legacy_collection",
    "selected_detail",
]
PROFILE_SUBSECTIONS = [
    "legacy_collection",
]
SELECTED_DETAIL_SUBSECTIONS = [
    "selection",
    "aggregate",
    "detail",
]


class NullablePairsTests(unittest.TestCase):
    def schema_path(self, filename):
        return ROOT / "docs/schema" / filename

    def validate_strict(self, document, filename):
        schema_file = self.schema_path(filename)
        schema = json_schema.load_schema(schema_file)
        return json_schema.validate(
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
        return json_schema.validate(
            document, schema, schema_file, strict=False)

    def test_profile_and_metrics_pairs_validate(self):
        for name in SCHEMA_COVERAGE["observed-profile-v3.schema.json"][1]:
            with self.subTest(fixture=name):
                document = json.loads((FIXTURES / name).read_text())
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
                        json_schema.validate(
                            module["provider_info"], node, schema_file,
                            strict=True),
                        [])
                    checked += 1
        self.assertGreater(checked, 0)

    def test_legacy_collection_gap_rules(self):
        # A partial legacy read in the shipped profile schema: the
        # counters require the internal gap count, the other gap keys
        # are required, and a read with no gap at all is refused.
        for name in ("profile-legacy.json", "metrics-legacy.json"):
            fixture = json.loads((FIXTURES / name).read_text())

            def valid(change, document=fixture):
                changed = copy.deepcopy(document)
                change(changed["evidence"])
                return self.validate_relaxed(
                    changed, "observed-profile-v3.schema.json") == []

            def clean(evidence, **internal):
                gap = evidence["legacy_collection"]
                del gap["unread_internal"]
                gap.update(unread_stats=0, rv_failed=False,
                           unknown_evidence=[], **internal)

            with self.subTest(fixture=name):
                self.assertTrue(valid(lambda evidence: None))
                self.assertFalse(valid(lambda evidence: evidence[
                    "legacy_collection"].pop("unread_internal")))
                for field in ("unread_stats", "rv_failed", "unknown_evidence"):
                    self.assertFalse(valid(lambda evidence: evidence[
                        "legacy_collection"].pop(field)), field)
                self.assertFalse(valid(clean))
                self.assertFalse(valid(
                    lambda evidence: clean(evidence, unread_internal=0)))
                for value in (1, 2 ** 64 - 1):
                    self.assertTrue(valid(
                        lambda evidence: clean(evidence, unread_internal=value)))
                for value in (-1, False, None):
                    self.assertFalse(valid(
                        lambda evidence: clean(evidence, unread_internal=value)))

    def test_diff_limitations_enum_matches_documented_vocabulary(self):
        # The delivered diff schema enumerates every limitation code
        # the renderer can emit (8 always + 3 input-dependent + 2
        # sided pre_fold, per the versioned doc).
        schema = json.loads(self.schema_path(
            "inventory-diff-v1.schema.json").read_text(encoding="utf-8"))
        enum = schema["properties"]["limitations"]["items"]["enum"]
        self.assertEqual(
            set(enum),
            {
                "absence_is_not_removal",
                "application_groups_use_recorded_paths",
                "counts_are_independent_windows",
                "host_boot_continuity_unknown",
                "physical_continuity_unknown",
                "process_continuity_unknown",
                "scope_completeness_unknown",
                "semantic_details_not_compared",
                "unknown_clock_basis",
                "unknown_clock_unit",
                "unknown_start_time_unit",
                "pre_fold_before",
                "pre_fold_after",
            })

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
                    self.assertEqual(
                        self.validate_strict(section, filename), [])

    def lane_documents(self):
        lanes = {"profile": [], "metrics": []}
        for name in SCHEMA_COVERAGE["observed-profile-v3.schema.json"][1]:
            lane = "profile" if name.startswith("profile-") else "metrics"
            document = json.loads((FIXTURES / name).read_text())
            lanes[lane].append((name, document))
        return lanes

    def test_envelope_subsections_are_exercised(self):
        # Guard: every subsection a real producer emits appears in
        # the fixtures of the lane that emits it. A subsection the
        # fixtures never carry is a subsection whose schema
        # regressions stay green.
        lanes = self.lane_documents()
        wanted = {"profile": PROFILE_SUBSECTIONS,
                  "metrics": METRICS_SUBSECTIONS}
        for lane, docs in lanes.items():
            key_sets = [set(document.get("evidence", {}).keys())
                        for _, document in docs]
            for subsection in wanted[lane]:
                with self.subTest(lane=lane, subsection=subsection):
                    self.assertTrue(
                        any(subsection in keys for keys in key_sets),
                        f"{subsection} never exercised in {lane} fixtures")
        details = [document["evidence"]["selected_detail"]
                   for _, document in lanes["metrics"]
                   if "selected_detail" in document.get("evidence", {})]
        self.assertGreater(len(details), 0)
        for subsection in SELECTED_DETAIL_SUBSECTIONS:
            with self.subTest(subsection=subsection):
                self.assertTrue(
                    any(subsection in section for section in details),
                    f"selected_detail.{subsection} never exercised")

    def test_profile_lane_carries_no_counter_state(self):
        # Producer-shape witness: the profile lane never carries a
        # counter snapshot or a ledger, renders event privacy, and
        # its rows are latency-mode legacy reads (latency objects).
        for name, document in self.lane_documents()["profile"]:
            with self.subTest(fixture=name):
                evidence = document.get("evidence", {})
                self.assertNotIn("counter_collection", evidence)
                self.assertNotIn("selected_detail", evidence)
                self.assertIn(
                    document["capture"]["privacy_mode"],
                    PROFILE_EVENT_PRIVACY)
                for row in document.get("functions", []):
                    self.assertIsInstance(
                        row.get("latency_ns"), dict,
                        "profile rows render latency objects")

    def test_metrics_lane_is_aggregate_only(self):
        # Producer-shape witness: the metrics lane only exists under
        # aggregate policies, so every metrics fixture renders
        # aggregate-only privacy; a passed ledger always records its
        # selection attempt; legacy and counter data never mix.
        for name, document in self.lane_documents()["metrics"]:
            with self.subTest(fixture=name):
                self.assertEqual(
                    document["capture"]["privacy_mode"], "aggregate-only")
                evidence = document.get("evidence", {})
                if "selected_detail" in evidence:
                    self.assertIn(
                        "selection", evidence["selected_detail"],
                        "a passed ledger records its selection attempt")
                if "legacy_collection" in evidence:
                    self.assertNotIn("counter_collection", evidence)

    def test_selected_detail_matches_k0_production_shape(self):
        # Production K0 records no window events and joins no
        # lineage; populated event rows and lineage are staged-only
        # shapes and must never appear as producer evidence.
        for name, document in self.lane_documents()["metrics"]:
            evidence = document.get("evidence", {})
            if "selected_detail" not in evidence:
                continue
            with self.subTest(fixture=name):
                section = evidence["selected_detail"]
                self.assertNotIn("lineage", section)
                self.assertEqual(section.get("events"), [])


if __name__ == "__main__":
    unittest.main()
