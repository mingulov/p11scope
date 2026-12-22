# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Committed gate suite for the claim-attribution checker.

Positive control plus one killing test per false-green site: deleted,
empty, extra and duplicated rows; off-line and lane-SHA citations;
absent and claim-text-only symbols; every schema clause; both v071
branches. Rows name claims by text, so a moved claim passes and an added,
reworded or removed one fails. Each test asserts the exact typed reason, not just exit != 0.
The 0.7.2 table runs under `--release 0.7.2`; the 0.7.3 table (the
checker's default) has its own positive control, extraction probes and
notes-pending twins below.
"""
import copy
import json
import os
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
TABLE73 = ROOT / "scripts" / "claim-attribution-v073.json"
NOTES73 = ROOT / "docs" / "releases" / "v0.7.3.md"
TIP = "03d6ee3ca"


def run_checker(*args):
    """The 0.7.2 table's checker run."""
    return run_release("0.7.2", *args)


def run_release(release, *args):
    return subprocess.run(
        [sys.executable, "-I", str(CHECKER), "--release", release, *args],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )


def load_table():
    return json.loads(TABLE.read_text(encoding="utf-8"))


def load_checker():
    return runpy.run_path(str(CHECKER))


def kinds(units):
    """The claim kinds of a unit set: each unit without its text digest."""
    return {unit.rsplit(":", 1)[0] for unit in units}


def of_kind(units, kind):
    """The units of one kind, in document order."""
    return [unit for unit in units if unit.rsplit(":", 1)[0] == kind]


def texts72():
    return ((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
            (ROOT / "docs" / "releases" / "v0.7.2.md").read_text(encoding="utf-8"),
            (ROOT / "docs" / "known-limitations.md").read_text(encoding="utf-8"))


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
        checker = load_checker()
        self.assertEqual(checker["DEFAULT_TIP"], TIP)
        self.assertEqual(checker["PROFILES"]["0.7.2"][2], TIP)
        self.assertEqual(checker["DEFAULT_RELEASE"], "0.7.3")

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

    # The off-line citation is a lane copy of LANE_TWIN made at test time:
    # same tree and parent, so the same patch-id, but a different commit
    # that is no ancestor of TIP. Fixture SHAs of pushed lane branches
    # read as "unknown commit" in clones that lack those branches (and
    # the branches were not kept), so the copy lives in a throwaway
    # object directory layered over the clone's own objects.
    LANE_TWIN = "eff962346e6a0959885786c89697eea56e6b7eac"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        common = subprocess.run(
            ["git", "rev-parse", "--git-common-dir"], capture_output=True,
            text=True, cwd=ROOT, check=True).stdout.strip()
        common = str((ROOT / common).resolve())
        cls._scratch = tempfile.mkdtemp(prefix="claim-attr-objects-")
        cls._saved_env = {key: os.environ.get(key) for key in (
            "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES")}
        os.environ["GIT_OBJECT_DIRECTORY"] = cls._scratch
        os.environ["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = str(
            Path(common) / "objects")
        ident = {"GIT_AUTHOR_NAME": "lane", "GIT_AUTHOR_EMAIL": "lane@example.invalid",
                 "GIT_COMMITTER_NAME": "lane", "GIT_COMMITTER_EMAIL": "lane@example.invalid"}
        tree = subprocess.run(
            ["git", "rev-parse", f"{cls.LANE_TWIN}^{{tree}}"], capture_output=True,
            text=True, cwd=ROOT, check=True).stdout.strip()
        parent = subprocess.run(
            ["git", "rev-parse", f"{cls.LANE_TWIN}^"], capture_output=True,
            text=True, cwd=ROOT, check=True).stdout.strip()
        cls.LANE_SHA = subprocess.run(
            ["git", "commit-tree", tree, "-p", parent, "-m", "lane copy of the twin"],
            capture_output=True, text=True, cwd=ROOT, check=True,
            env={**os.environ, **ident}).stdout.strip()
        cls.OFFLINE_SHA = cls.LANE_SHA

    @classmethod
    def tearDownClass(cls):
        for key, value in cls._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(cls._scratch, True)
        super().tearDownClass()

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
        for anchor in ("CHANGELOG:Added", "CHANGELOG:Changed", "CHANGELOG:Fixed",
                       "notes:whatsnew", "notes:upgrade", "KI-20", "X-1"):
            self.assertIn(anchor, kinds(units))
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
        with self.subTest("text-outside-the-bullets"):
            probe = in72("### Known limitations",
                         "A claim in a paragraph.\n\n- Hidden.\n\n### Known limitations")
            _, perrs = checker["extract_units_from_texts"](probe, notes, kilimits)
            self.assertIn("CHANGELOG.md 0.7.2 Fixed: text outside the bullets", perrs)
        with self.subTest("two-claims-with-one-text"):
            probe = in72("### Known limitations",
                         "- Twice.\n- Twice.\n\n### Known limitations")
            _, perrs = checker["extract_units_from_texts"](probe, notes, kilimits)
            self.assertTrue(any("two claims carry the same text" in e for e in perrs), perrs)

    def _units(self, changelog, notes, kilimits):
        units, errors = load_checker()["extract_units_from_texts"](changelog, notes, kilimits)
        self.assertEqual(errors, [])
        return units

    def _drift(self, units):
        """(claims without a row, rows without a claim): the checker's verdict sets."""
        rows = {row["unit"] for row in load_table()["rows"]}
        return (set(units) - rows, rows - set(units))

    def test_a_moved_claim_keeps_its_row(self):
        changelog, notes, kilimits = texts72()
        self.assertEqual(self._drift(self._units(changelog, notes, kilimits)), (set(), set()))
        head, sep, sect72 = changelog.partition("## [0.7.2]")
        sm = re.search(r"^### Added\n\n(.*?)\n\n(?=^### )", sect72, re.M | re.S)
        bullets = load_checker()["_bullet_run"](sm.group(1).splitlines(), 0)[0]
        self.assertGreater(len(bullets), 1)
        # Lines inserted above, the bullets in another order and re-wrapped.
        rewrapped = "\n".join(" ".join(b.split()) for b in reversed(bullets))
        moved_changelog = ("Preamble.\n\n" + head + sep + sect72[:sm.start(1)] + rewrapped
                           + sect72[sm.end(1):])
        entries = re.findall(r"(?ms)^### KI-\d+:.*?(?=^##)", kilimits)
        first, second = entries[0], entries[1]
        self.assertIn(first + second, kilimits)
        moved_kilimits = "Preamble.\n\n" + kilimits.replace(first + second, second + first, 1)
        self.assertNotEqual(moved_kilimits, "Preamble.\n\n" + kilimits)
        units = self._units(moved_changelog, "Preamble.\n\n" + notes, moved_kilimits)
        self.assertEqual(self._drift(units), (set(), set()))

    def test_an_added_changed_or_removed_claim_fails(self):
        changelog, notes, kilimits = texts72()
        head, sep, sect72 = changelog.partition("## [0.7.2]")

        def in72(old, new):
            self.assertIn(old, sect72)
            return head + sep + sect72.replace(old, new, 1)

        sm = re.search(r"^### Added\n\n(.*?)\n\n(?=^### )", sect72, re.M | re.S)
        first = load_checker()["_bullet_run"](sm.group(1).splitlines(), 0)[0][0]
        entry = re.search(r"(?ms)^### KI-20:.*?(?=^##)", kilimits).group(0)
        cases = [
            # name, texts, claims without a row, rows without a claim
            ("added-bullet", (in72("### Known limitations",
                                   "- Synthetic probe bullet.\n\n### Known limitations"),
                              notes, kilimits), {"CHANGELOG:Fixed"}, set()),
            ("changed-bullet", (in72(first, first + " Always."), notes, kilimits),
             {"CHANGELOG:Added"}, {"CHANGELOG:Added"}),
            ("removed-bullet", (in72(first, ""), notes, kilimits), set(), {"CHANGELOG:Added"}),
            ("bullet-moved-to-another-heading",
             (head + sep + sect72.replace(first, "", 1).replace(
                 "### Changed\n\n", "### Changed\n\n" + first + "\n", 1), notes, kilimits),
             {"CHANGELOG:Changed"}, {"CHANGELOG:Added"}),
            ("changed-note", (changelog, notes.replace("`--key-sizes`", "`--key-size`", 1),
                              kilimits), {"notes:whatsnew"}, {"notes:whatsnew"}),
            ("changed-ki-body", (changelog, notes, kilimits.replace(
                entry, entry + "One more sentence.\n\n", 1)), {"KI-20"}, {"KI-20"}),
            ("removed-ki", (changelog, notes, kilimits.replace(entry, "", 1)), set(), {"KI-20"}),
            ("added-ki", (changelog, notes, kilimits.replace(
                entry, entry + "### KI-97: synthetic limit\n\nPlain.\n\n", 1)),
             {"KI-97"}, set()),
        ]
        for name, texts, unrowed, orphaned in cases:
            with self.subTest(name):
                missing, extra = self._drift(self._units(*texts))
                self.assertEqual((kinds(missing), kinds(extra)), (unrowed, orphaned))
                self.assertEqual((len(missing), len(extra)), (len(unrowed), len(orphaned)))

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


# The 0.7.3 notes shape: four fixes, four upgrade notes.
SYNTHETIC_NOTES73 = """# p11scope v0.7.3

What's fixed:

- One.
- Two
  continued.
- Three.
- Four.

Known issues in 0.7.3:

- [KI-48](../known-limitations.md#ki-48): pointer.

Upgrade notes:

- One.
- Two.
- Three.
- Four.

Install:
"""


class ClaimAttributionV073(unittest.TestCase):
    def _texts(self):
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        kilimits = (ROOT / "docs" / "known-limitations.md").read_text(encoding="utf-8")
        notes = NOTES73.read_text(encoding="utf-8") if NOTES73.exists() else None
        return changelog, notes, kilimits

    def _table(self):
        return json.loads(TABLE73.read_text(encoding="utf-8"))

    def _units(self, notes_text=None):
        changelog, notes, kilimits = self._texts()
        units, errors = load_checker()["extract_units_v073_from_texts"](
            changelog, notes if notes_text is None else notes_text, kilimits)
        self.assertEqual(errors, [])
        return units

    def _run_with(self, mutate=None, notes_text=None):
        table = self._table()
        if mutate:
            mutate(table["rows"])
        tmp = Path(tempfile.mkdtemp(prefix="claim-attr-v073-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        data = tmp / "table.json"
        data.write_text(json.dumps(table), encoding="utf-8")
        args = ["--data", str(data)]
        if notes_text is not None:
            notes = tmp / "v0.7.3.md"
            notes.write_text(notes_text, encoding="utf-8")
            args += ["--notes", str(notes)]
        return run_release("0.7.3", *args)

    def test_table_passes_by_default(self):
        proc = subprocess.run([sys.executable, "-I", str(CHECKER)], capture_output=True,
                              text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout[-4000:] + proc.stderr[-1000:])
        verdict = json.loads(proc.stdout)
        self.assertEqual(verdict["release"], "0.7.3")
        self.assertEqual(verdict["base"], "v0.7.2")
        self.assertEqual(verdict["units"]["missing"], [])
        self.assertEqual(verdict["units"]["extra"], [])
        notes_units = sorted(r["unit"] for r in self._table()["rows"]
                             if r["unit"].startswith("notes:"))
        self.assertEqual(verdict["units"]["pending"], [] if NOTES73.exists() else notes_units)

    def test_a_moved_note_still_passes(self):
        # The whole checker run, on the real notes with lines moved.
        notes = NOTES73.read_text(encoding="utf-8")
        bullets = load_checker()["_bullet_run"](
            notes.split("What's fixed:\n", 1)[1].splitlines(), 0)[0]
        first, second = bullets[0], bullets[1]
        self.assertIn(first + "\n", notes)
        self.assertIn(second + "\n", notes)
        moved = "Preamble.\n\n" + notes.replace(first, "\0", 1).replace(
            second, first, 1).replace("\0", second, 1)
        self.assertLess(moved.index(second), moved.index(first))
        proc = self._run_with(notes_text=moved)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout[-4000:] + proc.stderr[-1000:])
        verdict = json.loads(proc.stdout)
        self.assertEqual(verdict["units"]["pending"], [])
        self.assertIn("notes:fixed", kinds(row["unit"] for row in verdict["rows"]))

    def test_added_changed_and_removed_notes_fail(self):
        notes = NOTES73.read_text(encoding="utf-8")
        bullets = load_checker()["_bullet_run"](
            notes.split("Upgrade notes:\n", 1)[1].splitlines(), 0)[0]
        first = bullets[0]
        self.assertIn(first, notes)
        units = self._units()
        old = of_kind(units, "notes:upgrade")[0]
        for name, text, missing, extra in (
                ("added", notes.replace(first, "- A new note.\n" + first, 1), 1, 0),
                ("changed", notes.replace(first, first + " Always.", 1), 1, 1),
                ("removed", notes.replace(first, "", 1), 0, 1)):
            with self.subTest(name):
                proc = self._run_with(notes_text=text)
                self.assertEqual(proc.returncode, 1, msg=proc.stdout[-2000:])
                verdict = json.loads(proc.stdout)
                self.assertEqual((len(verdict["units"]["missing"]), len(verdict["units"]["extra"])),
                                 (missing, extra))
                if extra:
                    self.assertEqual(verdict["units"]["extra"], [old])
                    self.assertIn(f"extra row: unit {old} is not an extracted claim unit",
                                  proc.stdout)
                if missing:
                    fresh = verdict["units"]["missing"][0]
                    self.assertIn(f"missing row for unit {fresh} (docs/releases/v0.7.3.md",
                                  proc.stdout)

    def test_ki48_row_cites_its_commits_and_a_real_guard(self):
        row = next(r for r in self._table()["rows"] if r["id"] == "KI-48")
        self.assertTrue(row["commits"], "KI-48 cites the commits that added the disclosure")
        self.assertEqual(row["guard"], "kl-ki48#u01")
        proc = self._run_with(lambda rows: next(
            r for r in rows if r["id"] == "KI-48")["commits"][0].update(sha="01aff5baf"))
        self.assertEqual(proc.returncode, 1, msg=proc.stdout[-2000:])
        self.assertIn("predates range base v0.7.2", proc.stdout)

    def test_deleted_and_extra_rows_fail(self):
        fixed = of_kind(self._units(), "CHANGELOG:Fixed")[0]
        proc = self._run_with(lambda rows: rows.remove(
            next(r for r in rows if r["unit"] == fixed)))
        self.assertEqual(proc.returncode, 1)
        self.assertIn(f"missing row for unit {fixed}", proc.stdout)

        def extra(rows):
            clone = copy.deepcopy(next(r for r in rows if r["id"] == "KI-48"))
            clone["id"] = clone["unit"] = "KI-20"
            rows.append(clone)
        proc = self._run_with(extra)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("extra row: unit KI-20 is not an extracted claim unit", proc.stdout)

    def test_later_release_ki_is_no_072_or_073_unit(self):
        # A KI in a release section after 0.7.3 belongs to neither
        # table: the 0.7.2 rules skip it like the 0.7.3 section, and
        # the 0.7.3 rules read only their own section.
        checker = load_checker()
        changelog, _, kilimits = self._texts()
        notes72 = (ROOT / "docs" / "releases" / "v0.7.2.md").read_text(encoding="utf-8")
        self.assertEqual(kilimits.count("## Known limitations in 0.8.1\n"), 1)
        probe = kilimits.replace(
            "## Known limitations in 0.8.1\n",
            "## Known limitations in 0.8.1\n\n### KI-97: synthetic later limit\n\n"
            "plain explanation\n", 1)
        self.assertIn("### KI-97:", probe)
        units72, errs72 = checker["extract_units_from_texts"](changelog, notes72, probe)
        self.assertEqual(errs72, [])
        self.assertNotIn("KI-97", kinds(units72))
        units73, errs73 = checker["extract_units_v073_from_texts"](changelog, None, probe)
        self.assertEqual(errs73, [])
        self.assertNotIn("KI-97", kinds(units73))
        # Control: the same entry under an unlisted heading is a 0.7.2 unit.
        control = probe.replace("## Known limitations in 0.8.1\n", "## Elsewhere\n", 1)
        units_control, _ = checker["extract_units_from_texts"](changelog, notes72, control)
        self.assertIn("KI-97", kinds(units_control))

    def test_extraction_is_scoped_and_fail_closed(self):
        checker = load_checker()
        changelog, notes, kilimits = self._texts()
        units, errors = checker["extract_units_v073_from_texts"](changelog, None, kilimits)
        self.assertEqual(errors, [])
        self.assertIn("KI-48", kinds(units))
        self.assertIn("CHANGELOG:Fixed", kinds(units))
        self.assertFalse(any(u.startswith("notes:") for u in units))
        self.assertNotIn("KI-20", kinds(units), "a 0.7.2 KI is never a 0.7.3 unit")
        units72, errors72 = checker["extract_units_from_texts"](
            changelog, (ROOT / "docs" / "releases" / "v0.7.2.md").read_text(encoding="utf-8"),
            kilimits)
        self.assertEqual(errors72, [])
        self.assertNotIn("KI-48", kinds(units72), "a 0.7.3 KI is never a 0.7.2 unit")
        self.assertIn("KI-20", kinds(units72))
        with_notes, errors = checker["extract_units_v073_from_texts"](
            changelog, SYNTHETIC_NOTES73, kilimits)
        self.assertEqual(errors, [])
        self.assertEqual(len(of_kind(with_notes, "notes:fixed")), 4)
        self.assertEqual(len(of_kind(with_notes, "notes:upgrade")), 4)
        head, sep, rest = changelog.partition("## [0.7.2]")
        self.assertEqual(sep, "## [0.7.2]")
        # Probes edit the 0.7.3 section itself: a newer section
        # above it carries the same headings.
        pre73, sep73, sect73 = head.partition("## [0.7.3]")
        self.assertEqual(sep73, "## [0.7.3]")
        no_bullets73 = pre73 + sep73 + re.sub(
            r"(?ms)^### Fixed\n.*?(?=^### )", "", sect73)
        broken = [
            ("no-0.7.3-section", (head.replace("## [0.7.3]", "## [9.9.9]").replace(
                "## [Unreleased]", "## [9.9.9]") + sep + rest, None, kilimits)),
            ("no-bullets", (no_bullets73 + sep + rest, None, kilimits)),
            ("no-next-ki-section", (changelog, None, kilimits.replace(
                "## Known limitations in 0.7.3", "## Elsewhere").replace(
                "## Known limitations in the next release (unreleased)", "## Elsewhere"))),
            ("no-fixed-marker", (changelog, SYNTHETIC_NOTES73.replace("What's fixed:", "Fixed:"),
                                 kilimits)),
            ("empty-upgrade", (changelog, SYNTHETIC_NOTES73.replace(
                "Upgrade notes:\n\n- One.\n- Two.\n- Three.\n- Four.\n", "Upgrade notes:\n\n"),
                kilimits)),
        ]
        for name, texts in broken:
            with self.subTest(name):
                _, errs = checker["extract_units_v073_from_texts"](*texts)
                self.assertNotEqual(errs, [], msg=name)
        with self.subTest("inserted-bullet"):
            probe = pre73 + sep73 + sect73.replace(
                "### Known limitations",
                "- Synthetic probe bullet.\n\n### Known limitations", 1)
            punits, perrs = checker["extract_units_v073_from_texts"](
                probe + sep + rest, None, kilimits)
            self.assertEqual(perrs, [])
            fresh = set(punits) - set(units)
            self.assertEqual(kinds(fresh), {"CHANGELOG:Fixed"})
            self.assertEqual(len(punits), len(units) + 1)
            self.assertNotIn(fresh.pop(), {row["unit"] for row in self._table()["rows"]})


if __name__ == "__main__":
    unittest.main()
