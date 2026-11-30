#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Proxy-lane function rows carry distinct targets (one slot per target).

Count+split+names pass a duplicated proxy row: every proxy row is
["unknown"], so doubling one slot's target while dropping another keeps
the count, the per-module split and the names. The object canary already
pins cross-row target uniqueness; the proxy lane must too.
"""
import copy
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from _loader import load_path

SCRIPT = ROOT / "scripts/check-capture-evidence.py"
SOFT_PATH = "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"


def build_proxy(oracle):
    """A valid proxy-lane document, mirroring the checker's self-test."""
    clean_evidence = oracle.evidence_fixture(oracle.LEGACY_SURFACES)
    clean_evidence.update(table_entries=68, slots=68, active_slots=68,
                          attached_probes=136)
    clean = oracle.document_fixture(
        clean_evidence, schema=oracle.METRICS_SCHEMA, mode="metrics",
        privacy="aggregate-only")
    clean["functions"] = oracle.function_items(
        [(["C_GetFunctionList"], 1), (["C_Initialize"], 1)])
    proxy = copy.deepcopy(clean)
    proxy["capture"]["modules"][0]["path"] = SOFT_PATH
    proxy["evidence"]["discovery"][0]["path"] = SOFT_PATH
    proxy["evidence"]["discovery"][0]["objects"][0]["path"] = SOFT_PATH
    proxy_id = {key: oracle.PROXY_MODULE_FIXTURE[key] for key in ("dev", "ino", "sha256")}
    proxy["capture"]["modules"].append(dict(oracle.PROXY_MODULE_FIXTURE))
    proxy["evidence"]["discovery"].append(
        dict(
            oracle.PROXY_MODULE_FIXTURE,
            objects=[dict(oracle.PROXY_MODULE_FIXTURE, identity_source="mountinfo",
                          note=None, sources=["scan"])],
            sources=["scan"], corroborated=False, corroboration=["single_source"],
            tables=[
                {"version": [3, 2],
                 "entries": (oracle.SHORT_PREFIX_SLOTS
                             if index < oracle.PROXY_PREFIX_TABLES
                             else oracle.PROXY_TABLE_ENTRIES),
                 "source": "scan", "file_offset": 0x2000 + index * 840,
                 "linkage": "heuristic", "exports_agreeing": 0}
                for index in range(oracle.PROXY_TABLES)
            ],
            interfaces=0, skipped=[]))
    proxy["evidence"]["surfaces"][0]["source"] = f"{SOFT_PATH} table 2.40"
    proxy["evidence"]["surfaces"][0]["walk"] = "known_prefix"
    proxy["evidence"]["surfaces"] += [
        {"walk": "full", "functions": oracle.PROXY_TABLE_ENTRIES,
         "acquisition": "ok",
         "source": f"{oracle.PROXY_MODULE_FIXTURE['path']} table 3.2"}
        for _ in range(oracle.PROXY_SPILL)
    ] + [
        {"walk": "known_prefix", "functions": oracle.SHORT_PREFIX_SLOTS,
         "acquisition": "ok",
         "source": f"{oracle.PROXY_MODULE_FIXTURE['path']} table 3.2"}
        for _ in range(oracle.PROXY_PREFIX_TABLES)
    ]
    proxy["evidence"].update(
        table_entries=68 + oracle.PROXY_DECODED_ENTRIES,
        slots=68 + oracle.PROXY_PREFIX_SLOTS,
        attached_probes=2 * (68 + oracle.PROXY_PREFIX_SLOTS),
        discovery_uncorroborated_candidates=oracle.PROXY_SPILL,
        skipped=[],
        semantic_unverified_slots=68 + oracle.PROXY_PREFIX_SLOTS)
    soft_names = [[f"C_Fixture{index:02d}"] for index in range(68)]
    proxy["functions"] = oracle.function_items(
        [(soft_names[0], 1)] + [(names, 0) for names in soft_names[1:]]
    ) + oracle.function_items(
        [(["unknown"], 1)] + [(["unknown"], 0)] * (oracle.PROXY_PREFIX_SLOTS - 1),
        identity=proxy_id)
    proxy["evidence"]["modules_skipped"] = [
        {"name": oracle.PROXY_MODULE_FIXTURE["path"],
         "reason": oracle.proxy_prefix_reason(oracle.PROXY_PREFIX_TABLES)}]
    oracle.settle_fixture_verdict(proxy)
    return proxy


class ProxyTargetTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-capture-evidence.py is missing")
        self.oracle = load_path(SCRIPT)

    def check(self, document):
        self.oracle.validate_proxy_capacity_fallback(
            document, module_path=SOFT_PATH)

    def test_healthy_proxy_validates(self):
        """Healthy twin: the valid proxy document passes."""
        self.check(build_proxy(self.oracle))

    def test_duplicated_proxy_target_refused(self):
        """Killing test: two proxy rows sharing one target are refused."""
        document = build_proxy(self.oracle)
        rows = [row for row in document["functions"] if row["names"] == ["unknown"]]
        self.assertGreater(len(rows), 2, "fixture needs proxy rows to duplicate")
        rows[1]["target"] = copy.deepcopy(rows[0]["target"])
        rows[1]["ordinals"] = copy.deepcopy(rows[0]["ordinals"])
        with self.assertRaises(AssertionError):
            self.check(document)

    def test_duplicated_soft_target_refused(self):
        """Whole-class twin: soft rows need distinct targets too."""
        document = build_proxy(self.oracle)
        rows = [row for row in document["functions"] if row["names"] != ["unknown"]]
        self.assertGreater(len(rows), 2, "fixture needs soft rows to duplicate")
        rows[1]["target"] = copy.deepcopy(rows[0]["target"])
        rows[1]["ordinals"] = copy.deepcopy(rows[0]["ordinals"])
        with self.assertRaises(AssertionError):
            self.check(document)

    def test_relabelled_soft_surface_refused(self):
        """Killing test: a relabeled SoftHSM2 surface is refused."""
        document = build_proxy(self.oracle)
        document["evidence"]["surfaces"][0]["source"] = (
            f"{SOFT_PATH} table 9.9")
        with self.assertRaises(AssertionError):
            self.check(document)

    def test_relabelled_proxy_surface_refused(self):
        """Killing test: a relabeled proxy surface is refused."""
        document = build_proxy(self.oracle)
        document["evidence"]["surfaces"][-1]["source"] = (
            f"{self.oracle.PROXY_MODULE_FIXTURE['path']} table 9.9")
        with self.assertRaises(AssertionError):
            self.check(document)


if __name__ == "__main__":
    unittest.main()
