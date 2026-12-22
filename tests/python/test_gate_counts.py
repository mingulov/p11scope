#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Central gate-count validators refuse every malformed shape.

Every gate judge that scores a run selection or reads a suppression
counter uses scripts/ci/gate_counts.py instead of hand-rolled checks.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ci"))
import gate_counts  # noqa: E402
import key_operations_checks as shared  # noqa: E402
import key_operations_shortlived_checks as shortlived  # noqa: E402


class GateCountsTests(unittest.TestCase):
    def test_nonnegative_int_accepts_zero_and_positives(self):
        self.assertTrue(gate_counts.is_nonnegative_int(0))
        self.assertTrue(gate_counts.is_nonnegative_int(7))
        self.assertTrue(gate_counts.is_nonnegative_int(2**63))

    def test_nonnegative_int_refuses_negatives(self):
        self.assertFalse(gate_counts.is_nonnegative_int(-1))
        self.assertFalse(gate_counts.is_nonnegative_int(-9223372036854775808))

    def test_nonnegative_int_refuses_inexact_types(self):
        for bad in (True, False, 0.0, 3.0, "0", "7", None, [], {}, (1,)):
            self.assertFalse(gate_counts.is_nonnegative_int(bad), repr(bad))

    def test_selection_accepts_populated(self):
        self.assertTrue(gate_counts.valid_selection(3, ["a", "b", "c"]))
        self.assertTrue(gate_counts.valid_selection(1, ["a"]))
        self.assertTrue(gate_counts.valid_selection("50", ["a"]))
        self.assertTrue(gate_counts.valid_selection("007", ["a"] * 7))

    def test_selection_refuses_zero_and_empty(self):
        self.assertFalse(gate_counts.valid_selection(0, []))
        self.assertFalse(gate_counts.valid_selection(0, ["a"]))
        self.assertFalse(gate_counts.valid_selection(3, []))
        self.assertFalse(gate_counts.valid_selection("0", []))
        self.assertFalse(gate_counts.valid_selection("00", []))

    def test_selection_refuses_malformed_totals(self):
        for bad in (None, True, False, 3.0, "", " 3", "3 ", "+3",
                    "-1", "3.0", "abc", "\u00b2", [], {}):
            self.assertFalse(gate_counts.valid_selection(bad, ["a"]), repr(bad))

    def test_selection_refuses_unsized_evidence(self):
        self.assertFalse(gate_counts.valid_selection(3, None))
        self.assertFalse(gate_counts.valid_selection(3, 5))


class LossSubjectTests(unittest.TestCase):
    """The product's ring-loss gaps fail the key-operation lanes' gate.

    Each subject must fail with a reason that names events_lost and with
    one that does not.
    """

    def assert_loss(self, subject, reasons):
        for reason in reasons:
            ok, detail = shared.check_no_loss_gap(
                {"gaps": [{"subject": subject, "reason": reason}]})
            self.assertFalse(ok, reason)
            self.assertIn("loss gap", detail)

    def test_events_lost(self):
        self.assert_loss("native capture events lost", (
            "the EVENTS ring was full; the kernel refused records before "
            "the drain could read them (kernel reserve failures; exact "
            "count in events_lost)",
            "the EVENTS ring was full; the kernel refused records before "
            "the drain could read them"))

    def test_events_loss_unknown(self):
        self.assert_loss("native capture events loss unknown", (
            "the EVENTS ring-loss counter could not be read; events_lost "
            "may undercount until a later good read restores the exact "
            "cumulative total",
            "the EVENTS ring-loss counter could not be read"))


class HelperWiringTests(unittest.TestCase):
    """Every judge routes its count reads through gate_counts.

    The per-site behavioral twins prove malformed counts refuse; these
    pins prove the refusal comes from the shared helper, so an
    equivalent hand-rolled inline (which keeps verdicts green) still
    fails. Python judges are spied behaviorally; the shell summarize
    (a subprocess boundary) pins the import and call text.
    """

    def test_shared_judges_call_the_helper(self):
        real = shared.is_nonnegative_int
        calls = []

        def spy(value):
            calls.append(value)
            return real(value)

        with mock.patch.object(shared, "is_nonnegative_int",
                               side_effect=spy):
            ok, _ = shared.check_no_loss_gap({"gaps_suppressed": -1,
                                              "gaps": []})
            self.assertFalse(ok)
            self.assertTrue(calls, "no-loss-gap bypassed the helper")
            calls.clear()
            ok, _ = shared.check_ring_loss(
                {"observation": {"lifecycle": {"ring_loss": False}}})
            self.assertFalse(ok)
            self.assertTrue(calls, "ring-loss bypassed the helper")

    def test_shortlived_judges_call_the_helper(self):
        real = shortlived.is_nonnegative_int
        calls = []

        def spy(value):
            calls.append(value)
            return real(value)

        doc = {"callers": [], "edges": [], "instances": [],
               "semantic_edges": [{"caller": "c0", "module": "m0",
                                   "api_returns": {"count": True}}],
               "modules": [{"id": "m0", "paths": ["/p/provider.so"]}],
               "gaps": [], "gaps_suppressed": 0}
        with mock.patch.object(shortlived, "is_nonnegative_int",
                               side_effect=spy):
            with self.assertRaises(ValueError):
                shortlived.expectations(doc, "/f/signer", "/p/provider.so")
            self.assertTrue(calls, "expectations bypassed the helper")
            calls.clear()
            ok, _ = shortlived.check_shaped(
                {"D": 2, "D_retired": 2, "E1": 1, "E2": 1,
                 "suppressed": -1})
            self.assertFalse(ok)
            self.assertTrue(calls, "check_shaped bypassed the helper")

    def test_stall_summarize_wires_the_helper(self):
        text = (ROOT / "scripts/ci/joint-stall-live.sh").read_text()
        self.assertRegex(text, r"from\s+gate_counts\s+import\s+[(\s]*valid_selection")
        self.assertRegex(
            text, r"populated\s*=\s*valid_selection\s*\(\s*runs\s*,\s*checks\s*\)")
        self.assertRegex(text, r"stall_pass\s*=\s*populated\s+and")
        self.assertRegex(text, r"wedge_pass\s*=\s*populated\s+and")

    def test_no_hand_rolled_int_validation_remains(self):
        for name in ("key_operations_checks.py",
                     "key_operations_shortlived_checks.py"):
            text = (ROOT / "scripts/ci" / name).read_text()
            self.assertNotRegex(text, r"isinstance\([^)]*,\s*int\)")


if __name__ == "__main__":
    unittest.main()
