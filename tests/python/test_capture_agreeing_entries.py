#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""A scan table's export agreement binds to its own entries.

Clean metrics required exports_agreeing == 68 without relating it to
the table's entries, so a 92-entry table with 68 agreements passed as
export-corroborated. Agreement must equal entries (68 for SoftHSM2).
"""
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from _loader import load_path

SCRIPT = ROOT / "scripts/check-capture-evidence.py"


def build_corroborated(oracle):
    evidence = oracle.evidence_fixture(
        oracle.LEGACY_SURFACES + oracle.LEGACY_SURFACES, sources=("scan", "manifest"))
    evidence["surfaces"][0]["source"] = "/opt/p11.so table 2.40"
    evidence["surfaces"][1]["source"] = "legacy_function_list"
    evidence.update(table_entries=68, slots=68, attached_probes=136)
    document = oracle.document_fixture(
        evidence, schema=oracle.METRICS_SCHEMA, mode="metrics",
        privacy="aggregate-only")
    document["functions"] = oracle.function_items(
        [(["C_GetFunctionList"], 1), (["C_Initialize"], 1)])
    return document


class TableReadTests(unittest.TestCase):
    def test_a_table_without_a_version_was_read(self):
        read = load_path(SCRIPT).table_was_read
        self.assertTrue(read("full; version metadata unavailable"))
        self.assertFalse(read("known_prefix; version metadata unavailable"))


class AgreeingEntriesTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-capture-evidence.py is missing")
        self.oracle = load_path(SCRIPT)

    def check(self, document):
        self.oracle.validate_clean_metrics(
            document, {"C_Initialize": 1}, discovery="corroborated")

    def scan_tables(self, document):
        return [table for table in document["evidence"]["discovery"][0]["tables"]
                if table["source"] == "scan"]

    def test_healthy_corroborated_validates(self):
        """Healthy twin: 68 agreements on 68 entries pass."""
        self.check(build_corroborated(self.oracle))

    def test_agreeing_below_entries_refused(self):
        """Killing test: 68 agreements on 92 entries are refused."""
        document = build_corroborated(self.oracle)
        for table in self.scan_tables(document):
            table["entries"] = 92
        with self.assertRaises(AssertionError):
            self.check(document)

    def test_agreeing_above_sixty_eight_refused(self):
        """The SoftHSM2 pin stays: 92/92 is not a clean table."""
        document = build_corroborated(self.oracle)
        for table in self.scan_tables(document):
            table["entries"] = 92
            table["exports_agreeing"] = 92
        with self.assertRaises(AssertionError):
            self.check(document)

    def test_partial_agreement_refused(self):
        """Existing behavior stays: 67 agreements on 68 entries fail."""
        document = build_corroborated(self.oracle)
        for table in self.scan_tables(document):
            table["exports_agreeing"] = 67
        with self.assertRaises(AssertionError):
            self.check(document)


if __name__ == "__main__":
    unittest.main()
