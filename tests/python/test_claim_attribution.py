# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Committed gate suite for the v0.7.2 claim-attribution checker.

Positive control plus one killing test per false-green site: deleted,
empty, extra and duplicated rows; off-line and lane-SHA citations;
absent and claim-text-only symbols; every schema clause; both v071
branches. Each test asserts the exact typed reason, not just exit != 0.
"""
import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "check-claim-attribution.py"
TABLE = ROOT / "scripts" / "claim-attribution.json"
TIP = "577fda009"


def run_checker(*args):
    return subprocess.run(
        [sys.executable, "-I", str(CHECKER), *args],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )


def load_table():
    return json.loads(TABLE.read_text(encoding="utf-8"))


class ClaimAttribution(unittest.TestCase):
    def _mutated_table(self, mutate):
        table = load_table()
        mutate(table["rows"])
        tmp = Path(tempfile.mkdtemp(prefix="claim-attr-neg-"))
        data = tmp / "table.json"
        data.write_text(json.dumps(table), encoding="utf-8")
        self.addCleanup(shutil.rmtree, tmp, True)
        return data

    def _fails_with(self, data, *reasons, extra_args=()):
        proc = run_checker("--tip", TIP, "--data", str(data), *extra_args)
        self.assertNotEqual(proc.returncode, 0, msg=proc.stdout[-2000:])
        for reason in reasons:
            self.assertIn(reason, proc.stdout, msg=proc.stdout[-2000:])
        return proc

    def test_table_matches_ordered_state(self):
        # Ordered integration staging: rows tagged with a lane (work not
        # yet in the candidate) may fail ONLY with anticipatory reasons
        # (not-yet-extracted unit, off-line SHA). Everything else must
        # pass, the tagged set is pinned exactly, and the gap must stay
        # visible (an empty failure set means the exception was weakened
        # away, not resolved). Green pre- and post-integration at the
        # pinned c12 tip; the integrator additionally runs --tip=<cand>.
        proc = run_checker("--tip", TIP)
        verdict = json.loads(proc.stdout)
        table = load_table()
        tagged = {r["unit"] for r in table["rows"] if "lane" in r}
        self.assertEqual(tagged, {"CHANGELOG:Changed:24"})
        self.assertEqual(verdict["units"]["missing"], [])
        for unit in verdict["units"]["extra"]:
            self.assertIn(unit, tagged, msg=f"untagged extra unit {unit}")
        failed = [r for r in verdict["rows"] if r["verdict"] != "pass"]
        self.assertNotEqual(failed, [], msg="ordered gap must stay visible")
        for row in failed:
            self.assertIn(row["unit"], tagged, msg=f"untagged row failed: {row['id']}")
            for reason in row["reasons"]:
                self.assertIn(
                    "is not an extracted claim unit", reason, msg=f"non-anticipatory: {reason}"
                )
            for cite in row["commits"]:
                if cite.get("verdict") == "fail":
                    self.assertIn(
                        "not an ancestor of tip",
                        cite.get("reason", ""),
                        msg=f"non-anticipatory: {cite}",
                    )

    def test_deleted_row_fails(self):
        data = self._mutated_table(lambda rows: rows.pop(0))
        self._fails_with(data, "missing row for unit")

    def test_empty_table_fails(self):
        data = self._mutated_table(lambda rows: rows.clear())
        proc = self._fails_with(data, "missing row for unit")
        self.assertRegex(proc.stderr, r"0/\d+ units covered")

    def test_empty_row_fails(self):
        def mutate(rows):
            rows[0]["commits"] = []
            rows[0]["limits"] = []

        data = self._mutated_table(mutate)
        self._fails_with(data, "empty row carries no commits and no limits")

    def test_extra_row_fails(self):
        def mutate(rows):
            clone = copy.deepcopy(rows[0])
            clone["id"] = "KI-99"
            clone["unit"] = "KI-99"
            rows.append(clone)

        data = self._mutated_table(mutate)
        self._fails_with(data, "extra row: unit KI-99 is not an extracted claim unit")

    def test_duplicate_unit_fails(self):
        def mutate(rows):
            clone = copy.deepcopy(rows[0])
            clone["id"] = "KI-15-DUP"
            rows.append(clone)

        data = self._mutated_table(mutate)
        self._fails_with(data, "duplicated unit")

    def test_offline_sha_fails(self):
        def mutate(rows):
            rows[0]["commits"][0]["sha"] = "584d66f022678f8b24542d123c09d410fb8e45d9"
            rows[0]["commits"][0]["symbols"] = ["validate_schema"]

        data = self._mutated_table(mutate)
        self._fails_with(data, "not an ancestor of tip")

    def test_lane_sha_fails_with_hint(self):
        def mutate(rows):
            rows[0]["commits"][0]["sha"] = "7eca4d448"

        data = self._mutated_table(mutate)
        self._fails_with(
            data,
            "not an ancestor of tip",
            "cite e51b568843236688834daabf1c03963ee5802b07 instead",
        )

    def test_absent_symbol_fails(self):
        def mutate(rows):
            rows[0]["commits"][0]["symbols"] = ["queue_reseed_for_ended_feeds_definitely_missing"]

        data = self._mutated_table(mutate)
        self._fails_with(data, "symbols absent from diff")

    def test_claim_only_symbol_fails(self):
        def mutate(rows):
            for row in rows:
                for cite in row.get("commits", []):
                    if cite.get("sha", "").startswith("6e0b9576a"):
                        cite["symbols"] = ["keeps its row until the FIFO"]
                        return
            raise AssertionError("6e0b9576a citation vanished from the table")

        data = self._mutated_table(mutate)
        self._fails_with(data, "symbols only in claim texts, no implementation hit")

    def test_v071_present_violation_fails(self):
        def mutate(rows):
            for row in rows:
                if row["id"] == "KI-23":
                    row["limits"][0]["v071"] = "present"
                    return
            raise AssertionError("KI-23 row vanished from the table")

        data = self._mutated_table(mutate)
        self._fails_with(data, "want present")

    def test_v071_absent_violation_fails(self):
        def mutate(rows):
            for row in rows:
                if row["id"] == "KI-35":
                    row["limits"][0]["v071"] = "absent"
                    return
            raise AssertionError("KI-35 row vanished from the table")

        data = self._mutated_table(mutate)
        self._fails_with(data, "want absent")

    def test_guard_typo_fails(self):
        def mutate(rows):
            rows[0]["guard"] = "kl-nonexistent#u00"

        data = self._mutated_table(mutate)
        self._fails_with(data, "not found in tests/artifact_contracts.rs")

    def test_extraction_fail_closed(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("checker", str(CHECKER))
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        notes = (ROOT / "docs" / "releases" / "v0.7.2.md").read_text(encoding="utf-8")
        kilimits = (ROOT / "docs" / "known-limitations.md").read_text(encoding="utf-8")
        units, errors = checker.extract_units_from_texts(changelog, notes, kilimits)
        self.assertEqual(errors, [])
        for anchor in ("CHANGELOG:Added:0", "CHANGELOG:Changed:0", "CHANGELOG:Fixed:0",
                       "notes:whatsnew:0", "notes:upgrade:0", "KI-20", "X-1"):
            self.assertIn(anchor, units)
        table_units = {r["unit"] for r in load_table()["rows"]}
        self.assertEqual(set(units) - table_units, set(), msg="extractor/table drift")
        broken = [
            ("no-0.7.2-section", ("# empty\n", notes, kilimits)),
            ("no-whatsnew-marker", (changelog, notes.replace("What's new:", "News:"), kilimits)),
            ("missing-fixed", (changelog.replace("### Fixed\n", "### Frobnicate\n", 1), notes, kilimits)),
            ("no-ki", (changelog, notes, "# empty\n")),
            ("no-x1", (changelog, notes, kilimits.replace("(X-1)", "(X-9)"))),
        ]
        for name, texts in broken:
            with self.subTest(name):
                _, errs = checker.extract_units_from_texts(*texts)
                self.assertNotEqual(errs, [], msg=name)
        with self.subTest("inserted-bullet"):
            probe = changelog.replace(
                "### Known limitations",
                "- Synthetic probe bullet.\n\n### Known limitations",
                1,
            )
            punits, perrs = checker.extract_units_from_texts(probe, notes, kilimits)
            self.assertEqual(perrs, [])
            self.assertIn("CHANGELOG:Fixed:44", punits)
            self.assertEqual(len(punits), len(units) + 1)
            self.assertNotIn("CHANGELOG:Fixed:44", table_units)

    def test_schema_clauses(self):
        cases = [
            ("top-level", {"rows": {}}, "top-level {rows: [...]} object required"),
            ("row-object", {"rows": [None]}, "row object required"),
            ("string-field", None, "field 'id' required"),
            ("citation-object", None, "citation object required"),
            ("hex-sha", None, "non-empty hex sha required"),
            ("symbols-shape", None, "non-empty symbols array of single-line strings required"),
            ("limits-entry", None, "limits entry object required"),
            ("v071-choice", None, "v071 must be one of"),
        ]
        for name, skeleton, reason in cases:
            with self.subTest(name):
                if skeleton is not None:
                    table = skeleton
                else:
                    table = load_table()
                    row = table["rows"][0]
                    if name == "string-field":
                        row["id"] = ""
                    elif name == "citation-object":
                        row["commits"][0] = None
                    elif name == "hex-sha":
                        row["commits"][0]["sha"] = "not-hex!!"
                    elif name == "symbols-shape":
                        row["commits"][0]["symbols"] = []
                    elif name == "limits-entry":
                        row["limits"] = [None]
                    elif name == "v071-choice":
                        row["limits"] = [{"symbol": "x", "v071": "sometimes"}]
                tmp = Path(tempfile.mkdtemp(prefix="claim-attr-shape-"))
                data = tmp / "table.json"
                data.write_text(json.dumps(table), encoding="utf-8")
                self.addCleanup(shutil.rmtree, tmp, True)
                proc = run_checker("--tip", TIP, "--data", str(data))
                self.assertEqual(proc.returncode, 2, msg=proc.stdout[-2000:])
                self.assertIn(reason, proc.stdout, msg=proc.stdout[-2000:])


if __name__ == "__main__":
    unittest.main()
