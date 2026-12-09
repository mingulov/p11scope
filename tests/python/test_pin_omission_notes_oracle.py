#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""`pin_omission_notes` twins for scripts/check-capture-evidence.py.

The producer (`src/render.rs::Evidence`) publishes settled transient pin
omissions as proof notes whenever an omission heals with proof, and omits
the key — never null — when none settled. The oracle's exact evidence
key set must accept the key in every current lane (profile, metrics,
terminal trace) and validate its shape exactly: a nonempty list of
closed-shape notes with the pinned kind, the healed identity, the exact
omission window, and equal loss-count pairs (the proof that nothing
moved).

No root, no BPF, no observer: pure oracle twins over the checker's own
document fixtures.
"""

import copy
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts" / "check-capture-evidence.py"


def load_checker():
    spec = importlib.util.spec_from_file_location("check_capture_evidence", CHECKER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = load_checker()

# A settled quiet-host omission: SoftHSM omitted one merge, healed with
# the same identity and no per-module loss moved.
LIVE_NOTE = {
    "kind": "transient_pin_omission",
    "path": "/usr/lib64/pkcs11/libsofthsm2.so",
    "dev": [0, 37],
    "ino": 150603,
    "sha256": "611254bf118e3c4ef0f3ef3dd25667d984202ef10055b7d6d5da20d60898c5a5",
    "omitted_ns": 100,
    "rejoined_ns": 150,
    "settled_ns": 200,
    "duration_ns": 50,
    "module_entries_skipped_at_omission": 0,
    "module_entries_skipped_at_settle": 0,
    "module_history_skips_at_omission": 0,
    "module_history_skips_at_settle": 0,
    "module_refused_at_omission": False,
    "module_refused_at_settle": False,
    "module_lowered_at_omission": False,
    "module_lowered_at_settle": False,
}

TERMINAL_KEYS = {
    "privacy_mode": "allowlisted",
    "capture_aborted": None,
    "final_drain": False,
    "counters_available": True,
    "trace_truncated": False,
}


# Absent-key marker: `None` is itself a malformed value (a null list
# must be rejected, never read as absent), so omission needs its own word.
ABSENT = object()


def note(**overrides):
    """One valid note with field overrides applied (or removed)."""
    merged = copy.deepcopy(LIVE_NOTE)
    for key, value in overrides.items():
        if value is ABSENT:
            del merged[key]
        else:
            merged[key] = value
    return merged


def metrics_document(notes=(LIVE_NOTE,)):
    """A valid metrics document carrying the notes (or omitting them)."""
    document = CHECKER.document_fixture(
        CHECKER.evidence_fixture({}),
        schema=CHECKER.METRICS_SCHEMA,
        mode="metrics",
        privacy="aggregate-only",
    )
    if notes is not ABSENT:
        document["evidence"]["pin_omission_notes"] = copy.deepcopy(list(notes))
    return document


def profile_document(notes=(LIVE_NOTE,)):
    """A valid profile-v3 document carrying the notes (or omitting them)."""
    document = CHECKER.document_fixture(CHECKER.evidence_fixture({}))
    if notes is not ABSENT:
        document["evidence"]["pin_omission_notes"] = copy.deepcopy(list(notes))
    return document


def terminal_evidence(notes=(LIVE_NOTE,)):
    """A valid terminal trace EVIDENCE object, as the trace lanes feed it."""
    evidence = copy.deepcopy(
        CHECKER.document_fixture(CHECKER.evidence_fixture({}))["evidence"]
    )
    evidence.update(TERMINAL_KEYS)
    if notes is not ABSENT:
        evidence["pin_omission_notes"] = copy.deepcopy(list(notes))
    return evidence


class PinOmissionNotesOracleTests(unittest.TestCase):
    def test_live_note_rides_metrics_profile_and_terminal(self):
        # The producer's live shape validates through the real consumer
        # in every current lane.
        CHECKER.exact_metrics_schema(metrics_document())
        CHECKER.exact_profile_v3_selection(profile_document())
        CHECKER.exact_profile_v3_selection(terminal_evidence(), terminal=True)

    def test_absent_key_stays_valid_in_every_lane(self):
        # Absence when no omission settled is itself pinned: the
        # fixtures carry no notes field and still validate exactly.
        metrics = metrics_document(ABSENT)
        self.assertNotIn("pin_omission_notes", metrics["evidence"])
        CHECKER.exact_metrics_schema(metrics)
        profile = profile_document(ABSENT)
        self.assertNotIn("pin_omission_notes", profile["evidence"])
        CHECKER.exact_profile_v3_selection(profile)
        terminal = terminal_evidence(ABSENT)
        self.assertNotIn("pin_omission_notes", terminal)
        CHECKER.exact_profile_v3_selection(terminal, terminal=True)

    def test_malformed_notes_rejected(self):
        # The allowance is exact: a nonempty list of closed-shape proof
        # notes with the pinned kind, a well-formed identity, an exact
        # window, and equal loss-count pairs. Anything else — a
        # present-but-empty list, a non-list, a wrong kind, a malformed
        # identity, a backward or miscounted window, a moved pair, an
        # unknown or missing key, an out-of-range stamp inside an
        # otherwise consistent window, an unbounded stamp, an
        # equality-colliding non-bool flag, or a bool where a u64 is
        # required — fails closed in every lane.
        bad_note_values = [
            {"kind": "settled"},
            {"kind": None},
            {"path": ""},
            {"path": None},
            {"dev": [0]},
            {"dev": [0, 37, 1]},
            {"dev": ["0", 37]},
            {"dev": None},
            {"ino": -1},
            {"ino": "150603"},
            {"sha256": ""},
            {"sha256": None},
            {"sha256": "xyz"},
            {"sha256": "611254bf"},
            {"omitted_ns": -1},
            {"rejoined_ns": 50},
            {"rejoined_ns": 250},
            {"settled_ns": 120},
            {"duration_ns": 99},
            {"duration_ns": 101},
            {"module_entries_skipped_at_settle": 1},
            {"module_history_skips_at_omission": 1},
            {"module_refused_at_settle": True},
            {"module_lowered_at_omission": True},
            {"module_refused_at_settle": "false"},
            # Below: one-guard holes (each violates exactly one bound
            # while satisfying every sibling ordering guard; the two
            # refused_at shapes die at the typed boundary at entry level
            # and at the strict sibling equality in direct calls, so
            # those rows are vacuous, not kills).
            {"omitted_ns": -1, "rejoined_ns": 99, "duration_ns": 100},
            {"settled_ns": 1 << 70},
            {"module_refused_at_omission": 0},
            {"module_refused_at_settle": 0},
            # Below: bool/uint confusion shapes. Bool arithmetic erases
            # the type (True - 0 == 1), so the rejoined shape still kills
            # only via its uint check; the other four die at the typed
            # boundary at entry level and at the strict sibling equality
            # in direct calls (vacuous rows).
            {"omitted_ns": 0, "rejoined_ns": True, "duration_ns": 1},
            {"rejoined_ns": 101, "duration_ns": True},
            {"module_entries_skipped_at_omission": True,
             "module_entries_skipped_at_settle": 1},
            {"module_entries_skipped_at_omission": 1,
             "module_entries_skipped_at_settle": True},
            {"module_history_skips_at_omission": True,
             "module_history_skips_at_settle": 1},
            {"module_history_skips_at_omission": 1,
             "module_history_skips_at_settle": True},
            {"bogus": 1},
            {"kind": ABSENT},
            {"duration_ns": ABSENT},
        ]
        bad_values = [[note(**overrides)] for overrides in bad_note_values]
        bad_values += [
            [],
            None,
            {},
            "transient_pin_omission",
            [{"kind": "transient_pin_omission"}],
        ]
        for value in bad_values:
            with self.subTest(value=value):
                metrics = metrics_document(ABSENT)
                metrics["evidence"]["pin_omission_notes"] = copy.deepcopy(value)
                with self.assertRaises(AssertionError):
                    CHECKER.exact_metrics_schema(metrics)
                profile = profile_document(ABSENT)
                profile["evidence"]["pin_omission_notes"] = copy.deepcopy(value)
                with self.assertRaises(AssertionError):
                    CHECKER.exact_profile_v3_selection(profile)
                terminal = terminal_evidence(ABSENT)
                terminal["pin_omission_notes"] = copy.deepcopy(value)
                with self.assertRaises(AssertionError):
                    CHECKER.exact_profile_v3_selection(terminal, terminal=True)

    def test_historical_metrics_predates_the_key(self):
        # Retained v2-metrics documents predate the notes like the other
        # additive v3 disclosures, so the key is refused there.
        historical = CHECKER.document_fixture(
            CHECKER.evidence_fixture({}),
            schema=CHECKER.HISTORICAL_METRICS_SCHEMA,
            mode="metrics",
            privacy="aggregate-only",
        )
        self.assertNotIn("pin_omission_notes", historical["evidence"])
        CHECKER.exact_historical_metrics_schema(historical)
        historical["evidence"]["pin_omission_notes"] = [copy.deepcopy(LIVE_NOTE)]
        with self.assertRaises(AssertionError):
            CHECKER.exact_historical_metrics_schema(historical)


if __name__ == "__main__":
    unittest.main()
