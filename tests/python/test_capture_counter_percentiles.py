#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Counter latency percentiles are ordered and bounded when called.

Latency-mode p50/p95/p99 needed only u64, so U64_MAX percentiles with
max=1 passed. Called rows need present, ordered percentiles within
max; uncalled rows publish none (the object-canary rule).
"""
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from _loader import load_path

SCRIPT = ROOT / "scripts/check-capture-evidence.py"


def document(mode, rows):
    return {"evidence": {"counter_collection": {"mode": mode}},
            "functions": rows}


def timing(p50, p95, p99, total=1000, maximum=100, approximate=True):
    return {"approximate": approximate, "p50": p50, "p95": p95, "p99": p99,
            "total": total, "max": maximum}


class CounterPercentileTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/check-capture-evidence.py is missing")
        self.oracle = load_path(SCRIPT)

    def check(self, mode, rows):
        self.oracle.exact_counter_function_timing(document(mode, rows))

    def test_ordered_bounded_percentiles_pass(self):
        """Healthy twin: ordered percentiles within max pass."""
        self.check("latency", [{"calls": 3, "latency_ns": timing(50, 90, 95)}])

    def test_unbounded_percentiles_refused(self):
        """Killing test: U64_MAX percentiles with max=1 are refused."""
        huge = 2 ** 64 - 1
        with self.assertRaises(AssertionError):
            self.check("latency", [{"calls": 3,
                                    "latency_ns": timing(huge, huge, huge, maximum=1)}])

    def test_unordered_percentiles_refused(self):
        """p50 above p95 is refused."""
        with self.assertRaises(AssertionError):
            self.check("latency", [{"calls": 3, "latency_ns": timing(90, 50, 95)}])

    def test_called_with_missing_percentiles_refused(self):
        """A called row must publish its percentiles."""
        with self.assertRaises(AssertionError):
            self.check("latency", [{"calls": 3,
                                    "latency_ns": timing(None, None, None)}])

    def test_uncalled_row_without_percentiles_passes(self):
        """Healthy twin: an uncalled row publishes none."""
        self.check("latency", [{"calls": 0,
                                "latency_ns": timing(None, None, None, total=0, maximum=0)}])

    def test_uncalled_row_with_percentiles_refused(self):
        """An uncalled row must not publish percentiles."""
        with self.assertRaises(AssertionError):
            self.check("latency", [{"calls": 0,
                                    "latency_ns": timing(50, 90, 95, total=0, maximum=0)}])

    def test_non_u64_calls_refused(self):
        """The called judgment needs a u64 call count."""
        with self.assertRaises(AssertionError):
            self.check("latency", [{"calls": True,
                                    "latency_ns": timing(50, 90, 95)}])

    def test_timestamps_mode_unaffected(self):
        """Timestamps rows still publish no percentiles."""
        self.check("timestamps", [{"calls": 3,
                                   "latency_ns": timing(None, None, None, approximate=False)}])

    def test_timestamps_row_with_percentiles_refused(self):
        """Timestamps rows must not publish percentiles."""
        with self.assertRaises(AssertionError):
            self.check("timestamps", [{"calls": 3,
                                       "latency_ns": timing(50, 90, 95, approximate=False)}])

    def test_counts_mode_unaffected(self):
        """Counts rows still publish no timing at all."""
        self.check("counts", [{"calls": 3, "latency_ns": None}])



def gaps(samples, p50, p99, maximum):
    return {"max_inter_drain_gap_ms": maximum,
            "inter_drain_gap": {"samples": samples, "p50_ms": p50,
                                "p99_ms": p99, "max_ms": maximum}}


class GapDistributionTests(unittest.TestCase):
    def setUp(self):
        self.oracle = load_path(SCRIPT)

    def check(self, scheduling):
        self.oracle.exact_scheduling_gap_distribution(scheduling)

    def test_sampled_and_unsampled_twins_pass(self):
        self.check(gaps(9, 1, 7, 7))
        self.check(gaps(0, None, None, None) | {"max_inter_drain_gap_ms": 0})

    def test_samples_without_quantiles_refused(self):
        """A quantile above the buckets is the maximum, never null."""
        for scheduling in (gaps(9, 1, None, 7), gaps(9, None, 7, 7),
                           gaps(9, 1, 7, None)):
            with self.subTest(gaps=scheduling), self.assertRaises(AssertionError):
                self.check(scheduling)

    def test_quantile_above_maximum_refused(self):
        with self.assertRaises(AssertionError):
            self.check(gaps(9, 1, 8, 7))


if __name__ == "__main__":
    unittest.main()
