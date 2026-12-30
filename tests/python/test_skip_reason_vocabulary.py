# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Producer-to-validator skip-reason vocabulary (audit F-13, Package A).

The observer's public skip reasons are string constants in
src/render.rs (`capture_skipped_out`) and
src/render/verdict_matchers.rs (the verdict fold's finite reasons);
the release oracle accepts only
the reasons in scripts/check-capture-evidence.py
(DISCOVERY_REASONS/ENTRY_REASONS). F-13: the producer emitted
"physical identity is ambiguous; ..." while the validator rejected it,
so honest output failed the release gate. These tests read the actual
producer constants out of render.rs, feed every one through the real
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
import splitsources
CHECKER = runpy.run_path(str(ROOT / "scripts/check-capture-evidence.py"))
ORACLE = runpy.run_path(str(ROOT / "scripts/public-cli-oracle.py"))
RENDER_RS = ROOT / "src" / "render.rs"
SCHEMA_DOC = ROOT / "docs" / "schema" / "observed-profile-v3.md"

# The named public-reason constants `capture_skipped_out` renders, plus the
# gated "null pointer" literal it passes through for null slots.
PRODUCER_CONSTANTS = (
    "DISCOVERY_UNAVAILABLE",
    "ENTRY_UNAVAILABLE",
    "TABLE_UNAVAILABLE",
    "SHARED_OVERLAY_UNCERTAINTY",
    "PHYSICAL_IDENTITY_AMBIGUITY",
    "STATIC_GAP_INCOMPLETE",
    "STATIC_GAP_RECOVERED",
    # OD34: fixed product-limit skips name their limit.
    "PROCESS_VIEW_CAPACITY_EXHAUSTED",
    # View-collapse fix1: the deep-scan selection cap names its limit.
    "DEEP_SCAN_SELECTION_CAPPED",
    "LOADER_CONTEXT_CAPACITY_EXHAUSTED",
    # The owned-command reserve refuses a descendant arm by its own name.
    "LOADER_CONTEXT_CHILD_RESERVE",
    "LOADER_SCAN_LEDGER_EXCEEDED",
    "LOADER_ARM_LEDGER_FULL",
    # The renewing work-ceiling gap projects to its public reason.
    "DISCOVERY_WORK_CEILING_DEFERRED",
    # Never-stop discovery gaps: one bad manifest object, pre-arm path,
    # or live-ring dequeue gaps without aborting siblings.
    "MANIFEST_OBJECT_UNAVAILABLE",
    "MAPPINGS_KEPT_CHANGING",
    "LOADER_HOOK_UNSET_REASON",
    "LOADER_ON_OVERLAY_REASON",
    "LIST_NOT_SEEN_REASON",
    "PREARM_OBJECT_UNAVAILABLE",
    "DISCOVERY_TRANSPORT_UNAVAILABLE",
    # Gap-noise folds: mid-flight exits, scan-budget stops and
    # loader-context misses file under discovery subject with
    # finite reasons instead of the generic redaction.
    "MID_FLIGHT_REASON",
    "SCAN_BUDGET_REASON",
    "LOADER_CONTEXT_REASON",
    # Exit-rescan skips: the named exit row and its unproven twin.
    "EXIT_RESCAN_PUBLIC_REASON",
    "EXIT_RESCAN_UNPROVEN_PUBLIC_REASON",
    "DISCOVERY_WORK_CEILING_DEFERRED",
    # A stop while the programs were loaded.
    "STOPPED_BEFORE_ATTACH_REASON",
    # Run-tree scope gaps: survivors, degradation, unreadable
    # membership — filed under their own subject with finite reasons.
    "RUN_TREE_SURVIVORS",
    "RUN_TREE_DEGRADED",
    "RUN_TREE_MEMBERSHIP_UNKNOWN",
    # Learned-file gaps: first-run, overflow, file cap, table
    # cap, table unbind, unavailable, replaced/deleted,
    # operator-disabled, mount-namespace, unmarked-filesystem,
    # unjoined-note, ambiguous-note-key and unpinned-note-key
    # reasons under their own subject.
    "LEARNED_FIRST_RUN_REASON",
    "LEARNED_OVERFLOW_REASON",
    "LEARNED_CAP_REASON",
    "LEARNED_TABLE_CAP_REASON",
    "LEARNED_TABLE_UNBOUND_REASON",
    "LEARNED_TABLE_LATE_REASON",
    "LEARNED_TABLE_FILE_ONLY_REASON",
    "LEARNED_TABLE_SEARCH_ENDED_REASON",
    "LEARNED_TABLE_TOO_MANY_REASON",
    "LEARNED_TABLE_CUT_SHORT_REASON",
    "LEARNED_UNAVAILABLE_REASON",
    "LEARNED_REPLACED_DELETED_REASON",
    "LEARNED_UNNAMED_FILE_REASON",
    "LEARNED_DISABLED_REASON",
    "LEARNED_MOUNT_NAMESPACE_REASON",
    "LEARNED_UNMARKED_REASON",
    "LEARNED_UNJOINED_REASON",
    "LEARNED_NOTE_AMBIGUOUS_REASON",
    "LEARNED_NOTE_UNPINNED_REASON",
    "LEARNED_PROOF_PAST_RETENTION_REASON",
    "LEARNED_PROOF_SCATTERED_REASON",
    "LEARNED_PROOF_WITNESS_REASON",
    "LEARNED_PROOF_REFUSED_REASON",
    "LEARNED_PROOF_BUDGET_REASON",
    # Metrics short-lived scope (v0.7.2 disclosure): the one finite
    # reason a metrics-lane capture files when it loses short-lived
    # processes, under its own subject.
    "METRICS_SHORT_LIVED_REASON",
    # Counting-coverage, owned-pause and member-stop gaps: six
    # counting reasons, eight pause reasons and one member-stop reason
    # under their own subjects.
    "COVERAGE_RETIRED_REASON",
    "REWRITTEN_FILE_REASON",
    "REWRITTEN_FILE_PAUSE_REASON",
    "REWRITTEN_FILE_LEFT_REASON",
    "UNREAD_FILE_REASON",
    "PAUSE_ARM_FAILED_REASON",
    "PAUSE_RELEASE_UNPROVEN_REASON",
    "PAUSE_STOP_DOUBT_SEEN_REASON",
    "PAUSE_STOP_DOUBT_UNREAD_REASON",
    "PAUSE_STOP_DOUBT_HOOKS_REASON",
    "PAUSE_STOP_DOUBT_REMOVAL_REASON",
    "PAUSE_STOP_DOUBT_KEY_REASON",
    "PAUSE_STOP_DOUBT_ARM_REASON",
    "MEMBER_STOP_UNAVAILABLE_REASON",
)

# Tick-quantum and admission-window deferrals: the verdict fold's
# finite public reasons, via `capture_skipped_out`'s tick arms.
VERDICT_PRODUCER_CONSTANTS = (
    "TICK_QUANTUM_DEFERRED",
    "ADMISSION_WINDOW_PENDING",
)

# Owned-handoff gap reasons live under src/run.rs, in the one
# `handoff_reasons!` list (HANDOFF_GAP_* are subjects, not reasons, and stay out).
HANDOFF_PRODUCER_CONSTANTS = (
    "HANDOFF_REASON_STEP_PROFILE",
    "HANDOFF_REASON_STEP_TRACE",
    "HANDOFF_REASON_IDENTITY",
    "HANDOFF_REASON_TAIL_RETIRE",
    "HANDOFF_REASON_TAIL_CANCELLED",
    "HANDOFF_REASON_TAIL_DEADLINE",
    "HANDOFF_REASON_TAIL_DRAIN",
    "HANDOFF_REASON_EVENTS_DRAIN",
    "HANDOFF_REASON_EVENTS_OPEN",
    "HANDOFF_REASON_COUNTER",
    "HANDOFF_REASON_RING_LOSS",
    "HANDOFF_REASON_KERNEL",
)


def producer_constant_in(text, path, name):
    """The exact string value of a `const NAME: &str = "..."` in the given text."""
    match = re.search(
        r'const %s: &str =\s*\n?\s*"((?:[^"\\]|\\.)*)"' % re.escape(name),
        text,
    )
    assert match is not None, f"producer constant {name} missing from {path}"
    return match.group(1).replace('\\"', '"').replace("\\\\", "\\")


def producer_constant_from(path, name):
    """The exact string value of a `const NAME: &str = "..."` in a source file."""
    text = splitsources.read(str(Path(path).relative_to(ROOT)))
    return producer_constant_in(text, path, name)


def refusal_text(source, name):
    """What `FileRefusal::text` says for the refusal `name`."""
    match = re.search(r'Self::%s => \{?\s*"((?:[^"\\]|\\.)*)"' % name, source, re.S)
    assert match is not None, f"no text for the refusal {name}"
    return re.sub(r"\\\n\s*", "", match.group(1))


def producer_constant(name):
    """The exact string value of a `const NAME: &str = "..."` in render.rs."""
    return producer_constant_from(RENDER_RS, name)


def producer_subject(name):
    """The exact string value of a `const NAME: &str = "..."` subject in render.rs."""
    text = splitsources.read("src/render.rs")
    match = re.search(
        r'const %s: &str =\s*\n?\s*"((?:[^"\\]|\\.)*)"' % re.escape(name),
        text,
    )
    assert match is not None, f"producer constant {name} missing from render.rs"
    return match.group(1).replace('\\"', '"').replace("\\\\", "\\")


def producer_reasons():
    """(entry, discovery, run_tree, learned, metrics, coverage, pause,
    member_stop, handoff, capture_start) reason sets as the producer
    defines them.

    Entry granularity (function subjects and the one gated null) renders
    "null pointer" or ENTRY_UNAVAILABLE; discovery scope renders one of the
    twenty-nine discovery reasons; the run-tree scope renders one of its three
    reasons under its own subject, the learned-file scope renders one
    of its eighteen reasons under its own subject, the metrics
    short-lived scope renders its one reason under its own subject,
    counting coverage renders its one reason, owned pause renders its
    two reasons, the member-stop scope renders its one reason, and
    owned handoff renders its twelve reasons (from src/run.rs).
    The split mirrors `capture_skipped_out`'s branches; the strings
    themselves come from the source, never from a copy pasted into
    this test.
    """
    const = {name: producer_constant(name) for name in PRODUCER_CONSTANTS}
    const["SECOND_COPY_REASON"] = producer_constant_from(
        ROOT / "crates" / "providers" / "src" / "refusal.rs", "SECOND_COPY_REASON"
    )
    refusal = splitsources.read("crates/providers/src/refusal.rs")
    rendered = re.search(r"fn file_refusal\(.*?\n}", splitsources.read("src/render.rs"), re.S)
    refusals = {
        refusal_text(refusal, name)
        for name in re.findall(r"FileRefusal::([A-Z]\w+),", rendered.group(0))
    }
    verdict_const = {
        name: producer_constant_from(
            ROOT / "src" / "render" / "verdict_matchers.rs", name
        )
        for name in VERDICT_PRODUCER_CONSTANTS
    }
    body = splitsources.read("src/render.rs")
    assert '"null pointer"' in body, "producer lost its null-slot literal"
    entry = {"null pointer", const["ENTRY_UNAVAILABLE"]}
    discovery = refusals | {
        const["DISCOVERY_UNAVAILABLE"],
        const["TABLE_UNAVAILABLE"],
        const["SHARED_OVERLAY_UNCERTAINTY"],
        const["PHYSICAL_IDENTITY_AMBIGUITY"],
        const["STATIC_GAP_INCOMPLETE"],
        const["STATIC_GAP_RECOVERED"],
        const["PROCESS_VIEW_CAPACITY_EXHAUSTED"],
        const["DEEP_SCAN_SELECTION_CAPPED"],
        const["LOADER_CONTEXT_CAPACITY_EXHAUSTED"],
        const["LOADER_CONTEXT_CHILD_RESERVE"],
        const["LOADER_SCAN_LEDGER_EXCEEDED"],
        const["LOADER_ARM_LEDGER_FULL"],
        const["DISCOVERY_WORK_CEILING_DEFERRED"],
        const["MANIFEST_OBJECT_UNAVAILABLE"],
        const["MAPPINGS_KEPT_CHANGING"],
        const["LOADER_HOOK_UNSET_REASON"],
        const["LOADER_ON_OVERLAY_REASON"],
        const["LIST_NOT_SEEN_REASON"],
        const["PREARM_OBJECT_UNAVAILABLE"],
        const["DISCOVERY_TRANSPORT_UNAVAILABLE"],
        const["MID_FLIGHT_REASON"],
        const["SCAN_BUDGET_REASON"],
        const["LOADER_CONTEXT_REASON"],
        const["DISCOVERY_WORK_CEILING_DEFERRED"],
        const["EXIT_RESCAN_PUBLIC_REASON"],
        const["EXIT_RESCAN_UNPROVEN_PUBLIC_REASON"],
        verdict_const["TICK_QUANTUM_DEFERRED"],
        verdict_const["ADMISSION_WINDOW_PENDING"],
    }
    run_tree = {
        const["RUN_TREE_SURVIVORS"],
        const["RUN_TREE_DEGRADED"],
        const["RUN_TREE_MEMBERSHIP_UNKNOWN"],
    }
    learned = {
        const["LEARNED_FIRST_RUN_REASON"],
        const["LEARNED_OVERFLOW_REASON"],
        const["LEARNED_CAP_REASON"],
        const["LEARNED_TABLE_CAP_REASON"],
        const["LEARNED_TABLE_UNBOUND_REASON"],
        const["LEARNED_TABLE_LATE_REASON"],
        const["LEARNED_TABLE_FILE_ONLY_REASON"],
        const["LEARNED_TABLE_SEARCH_ENDED_REASON"],
        const["LEARNED_TABLE_TOO_MANY_REASON"],
        const["LEARNED_TABLE_CUT_SHORT_REASON"],
        const["LEARNED_UNAVAILABLE_REASON"],
        const["LEARNED_REPLACED_DELETED_REASON"],
        const["LEARNED_UNNAMED_FILE_REASON"],
        const["LEARNED_DISABLED_REASON"],
        const["LEARNED_MOUNT_NAMESPACE_REASON"],
        const["LEARNED_UNMARKED_REASON"],
        const["LEARNED_UNJOINED_REASON"],
        const["LEARNED_NOTE_AMBIGUOUS_REASON"],
        const["LEARNED_NOTE_UNPINNED_REASON"],
        const["LEARNED_PROOF_PAST_RETENTION_REASON"],
        const["LEARNED_PROOF_SCATTERED_REASON"],
        const["LEARNED_PROOF_WITNESS_REASON"],
        const["LEARNED_PROOF_REFUSED_REASON"],
        const["LEARNED_PROOF_BUDGET_REASON"],
    }
    metrics = {const["METRICS_SHORT_LIVED_REASON"]}
    coverage = {
        const["COVERAGE_RETIRED_REASON"],
        const["REWRITTEN_FILE_REASON"],
        const["REWRITTEN_FILE_PAUSE_REASON"],
        const["REWRITTEN_FILE_LEFT_REASON"],
        const["UNREAD_FILE_REASON"],
        const["SECOND_COPY_REASON"],
    }
    pause = {
        const["PAUSE_ARM_FAILED_REASON"],
        const["PAUSE_RELEASE_UNPROVEN_REASON"],
        const["PAUSE_STOP_DOUBT_SEEN_REASON"],
        const["PAUSE_STOP_DOUBT_UNREAD_REASON"],
        const["PAUSE_STOP_DOUBT_HOOKS_REASON"],
        const["PAUSE_STOP_DOUBT_REMOVAL_REASON"],
        const["PAUSE_STOP_DOUBT_KEY_REASON"],
        const["PAUSE_STOP_DOUBT_ARM_REASON"],
    }
    member_stop = {const["MEMBER_STOP_UNAVAILABLE_REASON"]}
    capture_start = {const["STOPPED_BEFORE_ATTACH_REASON"]}
    # The macro writes the constants, so each is a `NAME = "..."` entry of it.
    run_text = splitsources.read("src/run.rs")
    handoff_const = dict(re.findall(
        r'\b(HANDOFF_REASON_\w+)\s*=\s*"([^"\\]*)"', run_text))
    assert set(handoff_const) == set(HANDOFF_PRODUCER_CONSTANTS), handoff_const
    handoff = set(handoff_const.values())
    assert (
        len(entry) == 2
        and len(refusals) == 6
        and len(discovery) == 33
        and len(run_tree) == 3
        and len(learned) == 24
        and len(metrics) == 1
        and len(coverage) == 6
        and len(pause) == 8
        and len(member_stop) == 1
        and len(handoff) == 12
        and len(capture_start) == 1
    ), (const, verdict_const, handoff_const)
    # The rows for the programs without a hook on the loader live in the crate
    # that both engines share; each subject has its own reason.
    last_look_path = ROOT / "crates" / "unseen" / "src" / "last_look.rs"
    last_look = {
        producer_constant_from(last_look_path, name)
        for name in ("ENDED_REASON", "LOADED_REASON", "UNCHECKED_REASON")
    }
    assert len(last_look) == 3, last_look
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
            producer_subject("METRICS_SHORT_LIVED_SUBJECT"),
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
        # function: `capture_skipped_out`'s gated_null branch renames an
        # unlinked table's null slot to plan::UNKNOWN_FUNCTION_NAME.
        plan = splitsources.read("src/plan.rs")
        match = re.search(r'UNKNOWN_FUNCTION_NAME: &str = "([^"]*)"', plan)
        self.assertIsNotNone(match, "plan subject constant missing")
        expected = {"name": match.group(1), "reason": "null pointer"}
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
        # the v0.7.2 metrics scope row; a drift between its hardcoded
        # copies and the producer vocabulary would fail closed (safe)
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
