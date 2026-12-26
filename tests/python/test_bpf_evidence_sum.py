#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The reported loss is the kernel's own number.

scripts/bpf-evidence-sum.py adds up the kernel's ring-loss counters from
bpftool output; `key_operations_checks.py kernel-loss` compares that sum
with the report. scripts/ci/key-operations-system.sh runs both live.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class BpfEvidenceSum(unittest.TestCase):
    """Sum EVIDENCE[0] (ring loss) over CPUs and maps from bpftool JSON."""

    HELPER = ROOT / "scripts/bpf-evidence-sum.py"

    def _run_helper(self, show_json, dumps, timeout=30):
        with tempfile.TemporaryDirectory(prefix="bpf-ev-") as tmp:
            show = Path(tmp) / "show.json"
            show.write_text(show_json, encoding="utf-8")
            args = [sys.executable, "-I", str(self.HELPER), "--show", str(show)]
            for map_id, dump_json in dumps.items():
                dump = Path(tmp) / f"dump-{map_id}.json"
                dump.write_text(dump_json, encoding="utf-8")
                args += ["--dump", f"{map_id}={dump}"]
            return subprocess.run(args, capture_output=True, text=True,
                                  timeout=timeout)

    def test_sums_key_zero_over_cpus_and_maps(self):
        show = json.dumps([
            {"id": 11, "name": "EVIDENCE", "max_entries": 9},
            {"id": 12, "name": "EVIDENCE", "max_entries": 9},
            {"id": 13, "name": "EVENTS", "max_entries": 4},
        ])
        dumps = {
            11: json.dumps([
                {"key": [0, 0, 0, 0], "values": [3, 0, 7, 0]},
                {"key": [1, 0, 0, 0], "values": [99, 99, 99, 99]},
            ]),
            12: json.dumps([
                {"key": [0, 0, 0, 0], "values": [1, 1, 1, 1]},
            ]),
        }
        proc = self._run_helper(show, dumps)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["maps"], [
            {"id": 11, "ring_loss_sum": 10, "cpus": 4},
            {"id": 12, "ring_loss_sum": 4, "cpus": 4},
        ])
        self.assertEqual(summary["total_ring_loss_sum"], 14)

    def test_empty_show_is_empty_summary(self):
        proc = self._run_helper("[]", {})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["maps"], [])
        self.assertEqual(summary["total_ring_loss_sum"], 0)

    def test_missing_key_zero_is_zero_not_an_error(self):
        show = json.dumps([{"id": 21, "name": "EVIDENCE", "max_entries": 9}])
        dumps = {21: json.dumps([
            {"key": [5, 0, 0, 0], "values": [1, 2]},
        ])}
        proc = self._run_helper(show, dumps)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["maps"],
                         [{"id": 21, "ring_loss_sum": 0, "cpus": 0}])
        self.assertEqual(summary["total_ring_loss_sum"], 0)

    def test_scalar_zero_key_counts(self):
        show = json.dumps([{"id": 31, "name": "EVIDENCE", "max_entries": 9}])
        dumps = {31: json.dumps([
            {"key": 0, "values": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]},
        ])}
        proc = self._run_helper(show, dumps)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["maps"],
                         [{"id": 31, "ring_loss_sum": 0, "cpus": 12}])
        self.assertEqual(summary["total_ring_loss_sum"], 0)

    def test_real_bpftool_hex_format_decodes(self):
        show = json.dumps([{"id": 41, "name": "EVIDENCE", "max_entries": 9}])
        zero8 = ["0x00"] * 8
        dumps = {41: json.dumps([
            {"key": ["0x00", "0x00", "0x00", "0x00"], "values": [
                {"cpu": 0, "value": ["0x03"] + zero8[1:]},
                {"cpu": 1, "value": ["0x07"] + zero8[1:]},
            ]},
            {"key": ["0x01", "0x00", "0x00", "0x00"], "values": [
                {"cpu": 0, "value": ["0x63"] + zero8[1:]},
            ]},
        ])}
        proc = self._run_helper(show, dumps)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["maps"],
                         [{"id": 41, "ring_loss_sum": 10, "cpus": 2}])
        self.assertEqual(summary["total_ring_loss_sum"], 10)


class ReportedLossIsTheKernels(unittest.TestCase):
    CHECKS = ROOT / "scripts/ci/key_operations_checks.py"

    def _judge(self, counted, published):
        report = {"observation": {"semantic_capture": {}}}
        if published is not None:
            report["observation"]["semantic_capture"]["events_lost"] = published
        with tempfile.TemporaryDirectory(prefix="kernel-loss-") as tmp:
            kernel = Path(tmp) / "kernel.json"
            kernel.write_text(json.dumps({"total_ring_loss_sum": counted}),
                              encoding="utf-8")
            doc = Path(tmp) / "report.json"
            doc.write_text(json.dumps(report), encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-I", str(self.CHECKS), "kernel-loss",
                 str(kernel), str(doc)],
                capture_output=True, text=True, timeout=30).returncode

    def test_equal_nonzero_counts_pass(self):
        self.assertEqual(self._judge(7, 7), 0)

    def test_a_different_published_number_fails(self):
        self.assertEqual(self._judge(7, 6), 1)
        self.assertEqual(self._judge(0, 1), 1)
        self.assertEqual(self._judge(7, 0), 1)

    def test_a_report_without_the_number_fails(self):
        self.assertEqual(self._judge(0, None), 1)

    def test_no_loss_at_all_compares_nothing(self):
        self.assertEqual(self._judge(0, 0), 3)


if __name__ == "__main__":
    unittest.main()
