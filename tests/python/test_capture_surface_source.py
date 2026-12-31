#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Single-table lanes pin every surface source, not just shape.

The surface multiset compared only (walk, functions), so a forged
provenance label passed every bare shape lane (clean scan, G1/G2/G3).
Version-matrix lanes already pin sources in their typed partition; these
lanes now pin them in exact_single_table_sources.
"""
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import report_reasons
from _loader import load_path

SCRIPT = ROOT / "scripts/check-capture-evidence.py"


def build_clean(oracle, discovery):
    sources = {"scan": ("scan",), "corroborated": ("scan", "manifest"),
               "manifest-only": ("manifest",)}[discovery]
    shape = (oracle.LEGACY_SURFACES + oracle.LEGACY_SURFACES
             if discovery == "corroborated" else oracle.LEGACY_SURFACES)
    evidence = oracle.evidence_fixture(shape, sources=sources)
    path = evidence["discovery"][0]["path"]
    if discovery == "scan":
        evidence["surfaces"][0]["source"] = f"{path} table 2.40"
    elif discovery == "corroborated":
        evidence["surfaces"][0]["source"] = f"{path} table 2.40"
        evidence["surfaces"][1]["source"] = "legacy_function_list"
    evidence.update(table_entries=68, slots=68, active_slots=68,
                    attached_probes=136)
    if discovery == "manifest-only":
        evidence.update(discovery_uncorroborated=1)
    document = oracle.document_fixture(
        evidence, schema=oracle.METRICS_SCHEMA, mode="metrics",
        privacy="aggregate-only")
    document["functions"] = oracle.function_items(
        [(["C_GetFunctionList"], 1), (["C_Initialize"], 1)])
    return document


def build_g2(oracle):
    evidence = oracle.evidence_fixture(
        oracle.LEGACY_SURFACES,
        sources=("scan", "manifest"))
    evidence["surfaces"][0]["source"] = (
        f"{evidence['discovery'][0]['path']} table 2.40")
    evidence["discovery"][0]["tables"] = [
        {
            "source": "scan",
            "version": [2, 40],
            "entries": 68,
            "file_offset": 12352,
            "linkage": "live_return",
            "exports_agreeing": 0,
        }
    ]
    evidence["discovery"][0]["corroboration"] = ["uncorroborated"]
    evidence["discovery"][0]["corroborated"] = False
    evidence.update(
        table_entries=68, slots=3, attached_probes=6, in_flight_at_end=1,
        discovery_uncorroborated=1,
        aliased=[sorted(oracle.G2_OK_NAMES)])
    return oracle.document_fixture(evidence)


def build_g3(oracle):
    evidence = oracle.evidence_fixture(
        oracle.LEGACY_SURFACES + oracle.LEGACY_SURFACES,
        sources=("scan", "manifest"))
    path = evidence["discovery"][0]["path"]
    evidence["surfaces"][0]["source"] = f"{path} table 2.40"
    evidence["surfaces"][1]["source"] = "symbols"
    evidence["discovery"][0]["tables"] = [
        {
            "source": "scan",
            "version": [2, 40],
            "entries": 68,
            "file_offset": 938016,
            "linkage": "exports",
            "exports_agreeing": 68,
        },
        {
            "source": "manifest",
            "version": [0, 0],
            "entries": 68,
            "file_offset": None,
            "linkage": "manifest",
            "exports_agreeing": None,
        },
    ]
    evidence["discovery"][0]["corroboration"] = ["agreed"]
    evidence.update(
        table_entries=68, slots=68, attached_probes=136, event_loss=1,
        unmatched_closes=1, discovery_truncated=1,
        skipped=[{"name": "discovery subject",
                  "reason": report_reasons.text("DISCOVERY_UNAVAILABLE")}],
        scheduling=oracle.scheduling_fixture(capture_event_loss=1))
    document = oracle.document_fixture(evidence)
    document["functions"] = oracle.function_items(
        [([name], calls) for name, calls in oracle.G3_COUNTS.items()])
    return document


class SurfaceSourceTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-capture-evidence.py is missing")
        self.oracle = load_path(SCRIPT)

    def test_clean_scan_healthy(self):
        """Healthy twin: table-labeled scan surface passes."""
        self.oracle.validate_clean_metrics(
            build_clean(self.oracle, "scan"), {"C_Initialize": 1})

    def test_clean_scan_forged_source_refused(self):
        """Killing test: a forged scan surface source is refused."""
        document = build_clean(self.oracle, "scan")
        document["evidence"]["surfaces"][0]["source"] = "forged-provenance"
        with self.assertRaises(AssertionError):
            self.oracle.validate_clean_metrics(document, {"C_Initialize": 1})

    def test_clean_corroborated_forged_source_refused(self):
        """Killing test: a duplicated legacy label is refused."""
        document = build_clean(self.oracle, "corroborated")
        document["evidence"]["surfaces"][0]["source"] = "legacy_function_list"
        with self.assertRaises(AssertionError):
            self.oracle.validate_clean_metrics(
                document, {"C_Initialize": 1}, discovery="corroborated")

    def test_clean_manifest_only_forged_source_refused(self):
        """Killing test: a table label on a manifest-only lane is refused."""
        document = build_clean(self.oracle, "manifest-only")
        path = document["evidence"]["discovery"][0]["path"]
        document["evidence"]["surfaces"][0]["source"] = f"{path} table 2.40"
        with self.assertRaises(AssertionError):
            self.oracle.validate_clean_metrics(
                document, {"C_Initialize": 1}, discovery="manifest-only")

    def test_g2_healthy(self):
        """Healthy twin: G2's legacy plus table surfaces pass."""
        self.oracle.validate_induced("G2", build_g2(self.oracle))

    def test_g2_forged_source_refused(self):
        """Killing test: G2 with a forged surface source is refused."""
        document = build_g2(self.oracle)
        document["evidence"]["surfaces"][0]["source"] = "forged-provenance"
        with self.assertRaises(AssertionError):
            self.oracle.validate_induced("G2", document)

    def test_g3_healthy(self):
        """Healthy twin: G3's legacy plus table surfaces pass."""
        self.oracle.validate_induced("G3", build_g3(self.oracle))

    def test_g3_forged_source_refused(self):
        """Killing test: G3 with a forged surface source is refused."""
        document = build_g3(self.oracle)
        document["evidence"]["surfaces"][0]["source"] = "forged-provenance"
        with self.assertRaises(AssertionError):
            self.oracle.validate_induced("G3", document)

    def test_unadmitted_table_version_refused(self):
        """A consistent 9.9 table and label are still refused."""
        document = build_clean(self.oracle, "scan")
        table = document["evidence"]["discovery"][0]["tables"][0]
        table["version"] = [9, 9]
        path = document["evidence"]["discovery"][0]["path"]
        document["evidence"]["surfaces"][0]["source"] = f"{path} table 9.9"
        with self.assertRaisesRegex(AssertionError, "admitted SoftHSM table"):
            self.oracle.validate_clean_metrics(document, {"C_Initialize": 1})

    def test_manifest_table_entries_pinned(self):
        """A 92-entry manifest table is refused on a 68-entry lane."""
        document = build_clean(self.oracle, "manifest-only")
        document["evidence"]["discovery"][0]["tables"][0]["entries"] = 92
        with self.assertRaisesRegex(AssertionError, "not a 68-entry table"):
            self.oracle.validate_clean_metrics(
                document, {"C_Initialize": 1}, discovery="manifest-only")

    def test_scan_table_entries_pinned(self):
        """A 92-entry scan table is refused on a 68-entry lane."""
        document = build_clean(self.oracle, "scan")
        document["evidence"]["discovery"][0]["tables"][0]["entries"] = 92
        with self.assertRaisesRegex(AssertionError, "not a 68-entry table"):
            self.oracle.validate_clean_metrics(document, {"C_Initialize": 1})

    def test_g1_healthy(self):
        """Healthy twin: G1's single true provenance row passes."""
        oracle = self.oracle
        evidence = oracle.evidence_fixture(
            oracle.G1_SURFACES, sources=("scan",))
        path = evidence["discovery"][0]["path"]
        evidence["surfaces"][0]["source"] = f"{path} table 2.40"
        evidence["discovery"][0]["tables"] = [
            {
                "source": "scan",
                "version": [2, 40],
                "entries": 67,
                "file_offset": 17216,
                "linkage": "live_return",
                "exports_agreeing": 0,
            }
        ]
        evidence["discovery"][0]["corroboration"] = ["single_source"]
        evidence.update(
            table_entries=68, slots=66, attached_probes=132,
            vendor_interfaces=0, interface_list="absent",
            aliased=[["C_CancelFunction", "C_WaitForSlotEvent"]],
            skipped=[
                {"name": "C_GetFunctionStatus",
                 "reason": report_reasons.text("NULL_POINTER_REASON")},
                {"name": "discovery subject",
                 "reason": report_reasons.text("MANIFEST_OBJECT_UNAVAILABLE")},
            ])
        self.oracle.validate_induced("G1", oracle.document_fixture(evidence))

    def test_g1_forged_source_refused(self):
        """Killing test: G1 with a forged surface source is refused."""
        oracle = self.oracle
        evidence = oracle.evidence_fixture(
            oracle.G1_SURFACES, sources=("scan",))
        evidence["surfaces"][0]["source"] = "forged-provenance"
        evidence["discovery"][0]["tables"] = [
            {
                "source": "scan",
                "version": [2, 40],
                "entries": 67,
                "file_offset": 17216,
                "linkage": "live_return",
                "exports_agreeing": 0,
            }
        ]
        evidence["discovery"][0]["corroboration"] = ["single_source"]
        evidence.update(
            table_entries=68, slots=66, attached_probes=132,
            vendor_interfaces=0, interface_list="absent",
            aliased=[["C_CancelFunction", "C_WaitForSlotEvent"]],
            skipped=[
                {"name": "C_GetFunctionStatus",
                 "reason": report_reasons.text("NULL_POINTER_REASON")},
                {"name": "discovery subject",
                 "reason": report_reasons.text("MANIFEST_OBJECT_UNAVAILABLE")},
            ])
        with self.assertRaises(AssertionError):
            self.oracle.validate_induced(
                "G1", oracle.document_fixture(evidence))

    def test_scan_label_follows_module_path(self):
        """The scan label adapts to the observed provider path."""
        document = build_clean(self.oracle, "scan")
        other = "/opt/other/libsoft.so"
        document["evidence"]["discovery"][0]["path"] = other
        document["evidence"]["discovery"][0]["objects"][0]["path"] = other
        document["capture"]["modules"][0]["path"] = other
        document["evidence"]["surfaces"][0]["source"] = f"{other} table 2.40"
        self.oracle.validate_clean_metrics(document, {"C_Initialize": 1})


if __name__ == "__main__":
    unittest.main()
