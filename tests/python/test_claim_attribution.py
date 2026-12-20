# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Committed gate suite for the claim-attribution checker.

Positive control plus one killing test per false-green site: deleted,
empty, extra and duplicated rows; off-line and lane-SHA citations;
absent and claim-text-only symbols; every schema clause; both v071
branches. Each test asserts the exact typed reason, not just exit != 0.
The 0.7.2 table runs under `--release 0.7.2`; the 0.7.3 table (the
checker's default) has its own positive control, site pins, extraction
probes and notes-pending twins below.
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
    nxt = None
    for heading in ("## Known limitations in the next release (unreleased)",
                    "## Known limitations in 0.7.3"):
        nxt = re.search(rf"(?ms)^{re.escape(heading)}\n.*?(?=^## )", kilimits)
        if nxt:
            break
    # KI sections of releases after 0.7.3 hold no 0.7.2 units.
    later = [found for found in (
        re.search(rf"(?ms)^{re.escape(heading)}\n.*?(?=^## )", kilimits)
        for heading in ("## Known limitations in 0.8.1",)) if found]
    for found in re.finditer(r"(?m)^### (KI-\d+):", kilimits):
        if nxt and nxt.start() <= found.start() < nxt.end():
            continue
        if any(sect.start() <= found.start() < sect.end() for sect in later):
            continue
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


def _v073_sites(changelog, notes, kilimits):
    """{unit: 'path:line'} for 0.7.3, following the extractor's rules."""
    sites = {}
    m = re.search(r"^## \[0\.7\.3\].*?(?=^## \[0\.7\.2\])",
                  changelog, re.M | re.S)
    if not m:
        m = re.search(r"^## \[Unreleased\].*?(?=^## \[0\.7\.2\])",
                      changelog, re.M | re.S)
    sect = m.group(0)
    for section in ("Added", "Changed", "Fixed"):
        sm = re.search(rf"^### {section}\n(.*?)(?=^### |\Z)", sect, re.M | re.S)
        if not sm:
            continue
        base = changelog.count("\n", 0, m.start() + sm.start(1))
        for pos, (start, _) in enumerate(_bullets_with_lines(sm.group(1).splitlines())):
            sites[f"CHANGELOG:{section}:{pos}"] = f"CHANGELOG.md:{base + start + 1}"
    if notes is not None:
        note_lines = notes.splitlines()
        for marker, key in (("What's fixed:", "notes:fixed"), ("Upgrade notes:", "notes:upgrade")):
            first = note_lines.index(marker) + 1
            for pos, (start, _) in enumerate(_bullets_with_lines(note_lines[first:])):
                sites[f"{key}:{pos}"] = f"docs/releases/v0.7.3.md:{first + start + 1}"
    nxt = None
    for heading in ("## Known limitations in the next release (unreleased)",
                    "## Known limitations in 0.7.3"):
        nxt = re.search(rf"(?ms)^{re.escape(heading)}\n.*?(?=^## )", kilimits)
        if nxt:
            break
    for found in re.finditer(r"(?m)^### (KI-\d+):", nxt.group(0)):
        sites[found.group(1)] = "docs/known-limitations.md:%d" % (
            kilimits.count("\n", 0, nxt.start() + found.start()) + 1)
    return sites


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

    def test_table_passes_against_the_notes_shape(self):
        # The notes rows are checked in full once a notes file exists.
        proc = self._run_with(notes_text=SYNTHETIC_NOTES73)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout[-4000:] + proc.stderr[-1000:])
        verdict = json.loads(proc.stdout)
        self.assertEqual(verdict["units"]["pending"], [])
        self.assertIn("notes:fixed:2", {row["unit"] for row in verdict["rows"]})

    def test_notes_rows_are_exact_once_notes_exist(self):
        fewer = SYNTHETIC_NOTES73.replace("- Four.\n\nKnown", "\nKnown", 1)
        proc = self._run_with(notes_text=fewer)
        self.assertEqual(proc.returncode, 1, msg=proc.stdout[-2000:])
        self.assertIn("extra row: unit notes:fixed:3 is not an extracted claim unit",
                      proc.stdout)
        def drop_upgrade(rows):
            rows.remove(next(r for r in rows if r["unit"] == "notes:upgrade:1"))
        proc = self._run_with(drop_upgrade, notes_text=SYNTHETIC_NOTES73)
        self.assertEqual(proc.returncode, 1, msg=proc.stdout[-2000:])
        self.assertIn("missing row for unit notes:upgrade:1", proc.stdout)

    def test_ki48_row_cites_its_commits_and_a_real_guard(self):
        row = next(r for r in self._table()["rows"] if r["unit"] == "KI-48")
        self.assertTrue(row["commits"], "KI-48 cites the commits that added the disclosure")
        self.assertEqual(row["guard"], "kl-ki48#u01")
        proc = self._run_with(lambda rows: next(
            r for r in rows if r["unit"] == "KI-48")["commits"][0].update(sha="01aff5baf"))
        self.assertEqual(proc.returncode, 1, msg=proc.stdout[-2000:])
        self.assertIn("predates range base v0.7.2", proc.stdout)

    def test_deleted_and_extra_rows_fail(self):
        proc = self._run_with(lambda rows: rows.remove(
            next(r for r in rows if r["unit"] == "CHANGELOG:Fixed:0")))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("missing row for unit CHANGELOG:Fixed:0", proc.stdout)

        def extra(rows):
            clone = copy.deepcopy(next(r for r in rows if r["unit"] == "KI-48"))
            clone["id"] = clone["unit"] = "KI-20"
            rows.append(clone)
        proc = self._run_with(extra)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("extra row: unit KI-20 is not an extracted claim unit", proc.stdout)

    def test_row_sites_match_derived_source_lines(self):
        changelog, notes, kilimits = self._texts()
        derived = _v073_sites(changelog, notes, kilimits)
        table = {row["unit"]: row["site"] for row in self._table()["rows"]}
        if notes is None:
            for unit, site in table.items():
                if unit.startswith("notes:"):
                    self.assertTrue(site.startswith("docs/releases/v0.7.3.md:"), msg=unit)
            table = {u: s for u, s in table.items() if not u.startswith("notes:")}
        self.assertEqual(derived, table)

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
        self.assertNotIn("KI-97", units72)
        units73, errs73 = checker["extract_units_v073_from_texts"](changelog, None, probe)
        self.assertEqual(errs73, [])
        self.assertNotIn("KI-97", units73)
        self.assertNotIn("KI-97", _derived_unit_sites(changelog, notes72, probe))
        # Control: the same entry under an unlisted heading is a 0.7.2 unit.
        control = probe.replace("## Known limitations in 0.8.1\n", "## Elsewhere\n", 1)
        units_control, _ = checker["extract_units_from_texts"](changelog, notes72, control)
        self.assertIn("KI-97", units_control)

    def test_extraction_is_scoped_and_fail_closed(self):
        checker = load_checker()
        changelog, notes, kilimits = self._texts()
        units, errors = checker["extract_units_v073_from_texts"](changelog, None, kilimits)
        self.assertEqual(errors, [])
        self.assertIn("KI-48", units)
        self.assertIn("CHANGELOG:Fixed:0", units)
        self.assertFalse(any(u.startswith("notes:") for u in units))
        self.assertNotIn("KI-20", units, "a 0.7.2 KI is never a 0.7.3 unit")
        units72, errors72 = checker["extract_units_from_texts"](
            changelog, (ROOT / "docs" / "releases" / "v0.7.2.md").read_text(encoding="utf-8"),
            kilimits)
        self.assertEqual(errors72, [])
        self.assertNotIn("KI-48", units72, "a 0.7.3 KI is never a 0.7.2 unit")
        self.assertIn("KI-20", units72)
        with_notes, errors = checker["extract_units_v073_from_texts"](
            changelog, SYNTHETIC_NOTES73, kilimits)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(u for u in with_notes if u.startswith("notes:")), [
            "notes:fixed:0", "notes:fixed:1", "notes:fixed:2", "notes:fixed:3",
            "notes:upgrade:0", "notes:upgrade:1", "notes:upgrade:2", "notes:upgrade:3"])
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
            fresh = "CHANGELOG:Fixed:%d" % len(
                [u for u in units if u.startswith("CHANGELOG:Fixed:")])
            self.assertIn(fresh, punits)
            self.assertEqual(len(punits), len(units) + 1)


if __name__ == "__main__":
    unittest.main()
