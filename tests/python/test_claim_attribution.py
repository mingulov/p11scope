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
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "check-claim-attribution.py"
TABLE = ROOT / "scripts" / "claim-attribution.json"
TIP = "03d6ee3ca"


def run_checker(*args):
    return subprocess.run(
        [sys.executable, "-I", str(CHECKER), *args],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )


def load_table():
    return json.loads(TABLE.read_text(encoding="utf-8"))


def load_checker():
    return runpy.run_path(str(CHECKER))


def _bullets_with_lines(lines):
    """(0-based start index, joined text) per bullet; the extractor's
    exact walk (_bullet_run), plus the start each bullet begins on."""
    out, cur, i = [], None, 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("- "):
            cur = [ln]
            out.append([i, cur])
        elif cur is not None and (ln.startswith(("  ", "\t")) or not ln.strip()):
            cur.append(ln)
        elif not ln.strip():
            pass
        else:
            break
        i += 1
    return [(start, "\n".join(body).strip()) for start, body in out]


def _derived_unit_sites(changelog, notes, kilimits):
    """{unit: 'path:line'} computed from the release docs at test time,
    following the extractor's section/marker/heading rules exactly."""
    sites = {}
    m = re.search(r"^## \[0\.7\.2\].*?(?=^## \[0\.7\.1\])", changelog, re.M | re.S)
    sect72 = m.group(0)
    for section in ("Added", "Changed", "Fixed"):
        sm = re.search(rf"^### {section}\n(.*?)(?=^### |\Z)", sect72, re.M | re.S)
        base = changelog.count("\n", 0, m.start() + sm.start(1))
        for pos, (start, _) in enumerate(_bullets_with_lines(sm.group(1).splitlines())):
            sites[f"CHANGELOG:{section}:{pos}"] = f"CHANGELOG.md:{base + start + 1}"
    note_lines = notes.splitlines()
    for marker, key in (("What's new:", "notes:whatsnew"), ("Upgrade notes:", "notes:upgrade")):
        first = note_lines.index(marker) + 1
        kept = [(s, b) for s, b in _bullets_with_lines(note_lines[first:])
                if "TODO(delta)" not in b]
        for pos, (start, _) in enumerate(kept):
            sites[f"{key}:{pos}"] = f"docs/releases/v0.7.2.md:{first + start + 1}"
    for found in re.finditer(r"(?m)^### (KI-\d+):", kilimits):
        sites[found.group(1)] = "docs/known-limitations.md:%d" % (
            kilimits.count("\n", 0, found.start()) + 1)
    found = re.search(r"(?m)^### .*\(X-1\)", kilimits)
    sites["X-1"] = "docs/known-limitations.md:%d" % (
        kilimits.count("\n", 0, found.start()) + 1)
    return sites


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

    def test_table_passes(self):
        proc = run_checker("--tip", TIP)
        self.assertEqual(
            proc.returncode,
            0,
            msg=(proc.stdout[-4000:] + "\n" + proc.stderr[-1000:]),
        )
        verdict = json.loads(proc.stdout)
        self.assertEqual(verdict["verdict"], "pass")
        self.assertEqual(verdict["units"]["missing"], [])
        self.assertEqual(verdict["units"]["extra"], [])

    def test_checker_default_tip_matches_suite_tip(self):
        self.assertEqual(load_checker()["DEFAULT_TIP"], TIP)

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

    # Fixture SHAs must be fetched by every clone that runs this suite:
    # unpushed lane branches resolve locally but read as "unknown commit"
    # in CI. Both pins below ride pushed preserved lane branches;
    # neither is an ancestor of TIP.
    OFFLINE_SHA = "7aa0d0de67877f13d2988186655251861ad73b81"
    LANE_SHA = "9cc5662b071e"
    LANE_TWIN = "eff962346e6a0959885786c89697eea56e6b7eac"

    def test_offline_sha_fails(self):
        def mutate(rows):
            rows[0]["commits"][0]["sha"] = self.OFFLINE_SHA
            rows[0]["commits"][0]["symbols"] = ["validate_schema"]

        data = self._mutated_table(mutate)
        self._fails_with(data, "not an ancestor of tip")

    def test_lane_sha_fails_with_hint(self):
        def mutate(rows):
            rows[0]["commits"][0]["sha"] = self.LANE_SHA

        data = self._mutated_table(mutate)
        self._fails_with(
            data,
            "not an ancestor of tip",
            f"cite {self.LANE_TWIN} instead",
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
        checker = load_checker()
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        notes = (ROOT / "docs" / "releases" / "v0.7.2.md").read_text(encoding="utf-8")
        kilimits = (ROOT / "docs" / "known-limitations.md").read_text(encoding="utf-8")
        units, errors = checker["extract_units_from_texts"](changelog, notes, kilimits)
        self.assertEqual(errors, [])
        for anchor in ("CHANGELOG:Added:0", "CHANGELOG:Changed:0", "CHANGELOG:Fixed:0",
                       "notes:whatsnew:0", "notes:upgrade:0", "KI-20", "X-1"):
            self.assertIn(anchor, units)
        table_units = {r["unit"] for r in load_table()["rows"]}
        self.assertEqual(set(units) - table_units, set(), msg="extractor/table drift")
        # Probes edit the 0.7.2 section itself: an Unreleased section
        # above it carries the same headings.
        head, sep, sect72 = changelog.partition("## [0.7.2]")
        self.assertEqual(sep, "## [0.7.2]")

        def in72(old, new):
            self.assertIn(old, sect72)
            return head + sep + sect72.replace(old, new, 1)

        broken = [
            ("no-0.7.2-section", ("# empty\n", notes, kilimits)),
            ("no-whatsnew-marker", (changelog, notes.replace("What's new:", "News:"), kilimits)),
            ("missing-fixed", (in72("### Fixed\n", "### Frobnicate\n"), notes, kilimits)),
            ("no-ki", (changelog, notes, "# empty\n")),
            ("no-x1", (changelog, notes, kilimits.replace("(X-1)", "(X-9)"))),
        ]
        for name, texts in broken:
            with self.subTest(name):
                _, errs = checker["extract_units_from_texts"](*texts)
                self.assertNotEqual(errs, [], msg=name)
        with self.subTest("inserted-bullet"):
            probe = in72(
                "### Known limitations",
                "- Synthetic probe bullet.\n\n### Known limitations",
            )
            punits, perrs = checker["extract_units_from_texts"](probe, notes, kilimits)
            self.assertEqual(perrs, [])
            fresh = "CHANGELOG:Fixed:%d" % len(
                [u for u in units if u.startswith("CHANGELOG:Fixed:")])
            self.assertIn(fresh, punits)
            self.assertEqual(len(punits), len(units) + 1)
            self.assertNotIn(fresh, table_units)

    def test_row_sites_match_derived_source_lines(self):
        # Row sites are derived from the release docs at test time and
        # compared exactly: a re-pin can drift only with this failing.
        checker = load_checker()
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        notes = (ROOT / "docs" / "releases" / "v0.7.2.md").read_text(encoding="utf-8")
        kilimits = (ROOT / "docs" / "known-limitations.md").read_text(encoding="utf-8")
        units, errors = checker["extract_units_from_texts"](changelog, notes, kilimits)
        self.assertEqual(errors, [])
        derived = _derived_unit_sites(changelog, notes, kilimits)
        self.assertEqual(set(derived), set(units))
        table = {row["unit"]: row["site"] for row in load_table()["rows"]}
        self.assertEqual(derived, table)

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
