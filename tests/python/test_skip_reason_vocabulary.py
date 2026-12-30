# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Producer-to-validator skip-reason vocabulary (audit F-13, Package A).

The observer's public skip reasons are the generated
docs/schema/reasons-v3.json (pinned to the `ReportReason` type by the
Rust test); the release oracle accepts only
the reasons in scripts/check-capture-evidence.py
(DISCOVERY_REASONS/ENTRY_REASONS and the other families). F-13: the producer emitted
"physical identity is ambiguous; ..." while the validator rejected it,
so honest output failed the release gate. These tests read the filed
reasons, feed every one through the real
validator, and require the two vocabularies to agree in both
directions — a reason added at either end without the other fails here.

Run: python3 -I tests/python/test_skip_reason_vocabulary.py -v
"""

import re
import runpy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reason_families

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import report_reasons
import splitsources
CHECKER = runpy.run_path(str(ROOT / "scripts/check-capture-evidence.py"))
ORACLE = runpy.run_path(str(ROOT / "scripts/public-cli-oracle.py"))
SCHEMA_DOC = ROOT / "docs" / "schema" / "observed-profile-v3.md"

# Reason family per filed subject: every subject of one reason maps to
# the same family (asserted below), so the filed reasons partition by
# subject exactly like `bounded_skip` dispatches by subject. A new
# subject fails the lookup and extends this map.
SUBJECT_FAMILIES = {
    "discovery subject": "discovery",
    "function name": "entry",
    "unknown": "entry",
    "run process tree": "run_tree",
    "learned provider file": "learned",
    "metrics short-lived scope": "metrics",
    "counting coverage": "coverage",
    "owned pause": "pause",
    "run first-map stop": "member_stop",
    "capture start": "capture_start",
    "pause arm": "handoff",
    "exec handoff": "handoff",
    "post-release pause revalidation": "handoff",
    "provider identity": "handoff",
    "original root tail": "handoff",
    "events drain": "handoff",
    "counter collection": "handoff",
    "ring loss report": "handoff",
    "kernel evidence": "handoff",
    "programs that ended, libraries loaded last may be missing": "last_look",
    "libraries loaded after the last look": "last_look",
    "libraries not checked after the last look": "last_look",
}


def producer_reasons():
    """(entry, discovery, run_tree, learned, metrics, coverage, pause,
    member_stop, handoff, capture_start, last_look) reason sets as the
    generated file defines them.

    Entry granularity (function subjects and the one gated null) renders
    "null pointer" or ENTRY_UNAVAILABLE; discovery scope renders one of the
    twenty-nine discovery reasons; the run-tree scope renders one of its three
    reasons under its own subject, the learned-file scope renders one
    of its eighteen reasons under its own subject, the metrics
    short-lived scope renders its one reason under its own subject,
    counting coverage renders its one reason, owned pause renders its
    two reasons, the member-stop scope renders its one reason, and
    owned handoff renders its twelve reasons.
    The split mirrors `bounded_skip`'s branches; the strings
    themselves come from the file, never from a copy pasted into
    this test.
    """
    families = {}
    for name in report_reasons.names():
        entry = report_reasons.load()[name]
        kinds = {SUBJECT_FAMILIES[subject] for subject in entry["subjects"]}
        assert len(kinds) == 1, f"{name} spans families: {kinds}"
        families.setdefault(kinds.pop(), set()).add(entry["text"])
    entry = families.pop("entry")
    discovery = families.pop("discovery")
    run_tree = families.pop("run_tree")
    learned = families.pop("learned")
    metrics = families.pop("metrics")
    coverage = families.pop("coverage")
    pause = families.pop("pause")
    member_stop = families.pop("member_stop")
    handoff = families.pop("handoff")
    capture_start = families.pop("capture_start")
    last_look = families.pop("last_look")
    assert not families, families
    assert (
        len(entry) == 2
        and len(discovery) == 33
        and len(run_tree) == 3
        and len(learned) == 24
        and len(metrics) == 1
        and len(coverage) == 6
        and len(pause) == 8
        and len(member_stop) == 1
        and len(handoff) == 12
        and len(capture_start) == 1
        and len(last_look) == 3
    ), {kind: len(texts) for kind, texts in families.items()}
    return (
        entry, discovery, run_tree, learned, metrics,
        coverage, pause, member_stop, handoff, capture_start, last_look,
    )


class SkipReasonVocabularyTests(unittest.TestCase):
    def test_validator_accepts_exactly_the_producer_vocabulary(self):
        (entry, discovery, run_tree, learned, metrics, coverage,
         pause, member_stop, handoff, capture_start, last_look) = producer_reasons()
        # Two-way: a producer reason the validator rejects fails here, and
        # so does a validator reason the producer never emits.
        self.assertEqual(set(CHECKER["ENTRY_REASONS"]), entry)
        self.assertEqual(set(CHECKER["DISCOVERY_REASONS"]), discovery)
        self.assertEqual(set(CHECKER["RUN_TREE_REASONS"]), run_tree)
        self.assertEqual(set(CHECKER["LEARNED_SKIP_REASONS"]), learned)
        self.assertEqual(set(CHECKER["METRICS_SKIP_REASONS"]), metrics)
        self.assertEqual(set(CHECKER["COVERAGE_RETIRED_REASONS"]), coverage)
        self.assertEqual(set(CHECKER["PAUSE_ARM_FAILED_REASONS"]), pause)
        self.assertEqual(set(CHECKER["MEMBER_STOP_UNAVAILABLE_REASONS"]), member_stop)
        self.assertEqual(set(CHECKER["HANDOFF_REASONS"]), handoff)
        self.assertEqual(set(CHECKER["CAPTURE_START_REASONS"]), capture_start)
        self.assertEqual(
            set().union(*CHECKER["LAST_LOOK_REASONS_BY_SUBJECT"].values()), last_look)

    def test_producer_extraction_covers_every_dispatched_family(self):
        # Meta-closure: the producer extraction above must cover every
        # reason family `bounded_skip` dispatches (derived mechanically
        # from the checker's own dispatch), so a family added to the
        # checker without extending the extraction fails here instead
        # of staying green on both sides.
        fams = producer_reasons()
        produced = set().union(*fams)
        self.assertEqual(
            reason_families.dispatched_reason_union(CHECKER), produced
        )

    def test_metrics_scope_subject_matches_the_producer(self):
        self.assertEqual(
            CHECKER["METRICS_SKIP_SUBJECT"],
            report_reasons.subjects("METRICS_SHORT_LIVED_REASON")[0],
        )

    def test_every_producer_reason_passes_bounded_skip(self):
        (entry, discovery, run_tree, learned, metrics, coverage,
         pause, member_stop, handoff, capture_start, last_look) = producer_reasons()
        for reason in sorted(capture_start):
            item = {"name": CHECKER["CAPTURE_START_SUBJECT"], "reason": reason}
            self.assertFalse(CHECKER["bounded_skip"](item), item)
        for reason in sorted(entry):
            item = {"name": "C_Initialize", "reason": reason}
            self.assertTrue(CHECKER["bounded_skip"](item), item)
        for reason in sorted(discovery):
            item = {"name": CHECKER["DISCOVERY_SUBJECT"], "reason": reason}
            self.assertFalse(CHECKER["bounded_skip"](item), item)
        for reason in sorted(run_tree):
            item = {"name": CHECKER["RUN_TREE_SUBJECT"], "reason": reason}
            self.assertFalse(CHECKER["bounded_skip"](item), item)
        for reason in sorted(learned):
            item = {"name": CHECKER["LEARNED_SKIP_SUBJECT"], "reason": reason}
            self.assertFalse(CHECKER["bounded_skip"](item), item)
        for reason in sorted(metrics):
            item = {"name": CHECKER["METRICS_SKIP_SUBJECT"], "reason": reason}
            self.assertFalse(CHECKER["bounded_skip"](item), item)
        for reason in sorted(coverage):
            item = {"name": CHECKER["COVERAGE_RETIRED_SUBJECT"], "reason": reason}
            self.assertFalse(CHECKER["bounded_skip"](item), item)
        for reason in sorted(pause):
            item = {"name": CHECKER["PAUSE_SKIP_SUBJECT"], "reason": reason}
            self.assertFalse(CHECKER["bounded_skip"](item), item)
        for reason in sorted(member_stop):
            item = {"name": CHECKER["MEMBER_STOP_SKIP_SUBJECT"], "reason": reason}
            self.assertFalse(CHECKER["bounded_skip"](item), item)
        by_subject = CHECKER["HANDOFF_REASONS_BY_SUBJECT"]
        for subject in sorted(by_subject):
            for reason in sorted(by_subject[subject]):
                self.assertIn(reason, handoff, (subject, reason))
                item = {"name": subject, "reason": reason}
                self.assertFalse(CHECKER["bounded_skip"](item), item)

    def test_gated_null_skip_matches_plan_subject(self):
        # The one entry-granularity skip whose subject is not a standard
        # function: the fold's gated_null branch renames an
        # unlinked table's null slot to plan::UNKNOWN_FUNCTION_NAME.
        plan = splitsources.read("src/plan.rs")
        match = re.search(r'UNKNOWN_FUNCTION_NAME: &str = "([^"]*)"', plan)
        self.assertIsNotNone(match, "plan subject constant missing")
        expected = {"name": match.group(1),
                    "reason": report_reasons.text("NULL_POINTER_REASON")}
        self.assertEqual(CHECKER["UNKNOWN_NULL_SKIP"], expected)
        self.assertTrue(CHECKER["bounded_skip"](dict(expected)))

    def test_schema_doc_names_every_public_reason(self):
        # The v2 vocabulary row documents five families; coverage,
        # pause, member-stop and handoff reasons predate this lane
        # and are still undocumented there (postponed: another lane
        # must word their subject scoping, not this one).
        (entry, discovery, run_tree, learned, metrics, _coverage,
         _pause, _member_stop, _handoff, capture_start, _last_look) = producer_reasons()
        doc = SCHEMA_DOC.read_text(encoding="utf-8")
        for reason in sorted(
                entry | discovery | run_tree | learned | metrics | capture_start):
            self.assertIn(reason, doc, f"schema doc omits {reason!r}")

    def test_oracle_skip_constants_match_canonical_vocabulary(self):
        # The public-cli oracle names two discovery-skip rows (the
        # disclosable deferral and the v0.8.0 exit-ambient row) plus
        # the v0.7.2 metrics scope row; a drift between its filed
        # rows and the producer vocabulary would fail closed (safe)
        # but silently stop qualifying, so pin the rows to their
        # canonical subjects and reasons.
        _, discovery, _, _, metrics, _, _, _, _, _, _ = producer_reasons()
        for key in ("DISCLOSABLE_DISCOVERY_SKIP", "EXIT_MID_FLIGHT_SKIP"):
            row = ORACLE[key]
            self.assertEqual(row["name"], CHECKER["DISCOVERY_SUBJECT"], key)
            self.assertIn(row["reason"], discovery, key)
        row = ORACLE["METRICS_SHORT_LIVED_SKIP"]
        self.assertEqual(row["name"], CHECKER["METRICS_SKIP_SUBJECT"])
        self.assertIn(row["reason"], metrics)


if __name__ == "__main__":
    unittest.main()
