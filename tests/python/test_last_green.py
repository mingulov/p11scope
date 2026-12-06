#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Fake-API tests for scripts/ci/last-green.py (no network, no gh).

Every test injects a canned fetch function shaped like gh api --paginate
output: runs lines "id sha conclusion" (newest first), jobs lines "name
conclusion" with real Actions matrix names. Covers: matrix legs, scanning
past ten runs, no green run, partial/failed matrices, coverage success
with coverage-report failure, current-run exclusion, API errors, and the
exact row strings.
"""
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts" / "ci" / "last-green.py"

_spec = importlib.util.spec_from_file_location("last_green", HELPER)
last_green = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(last_green)

BRANCH = "dev/v0.7.3"
REPO = "o/r"
CURRENT = "999"


def runs(*triples):
    out = []
    for triple in triples:
        if len(triple) == 3:
            triple = (*triple, "push")
        out.append(" ".join(triple))
    return out


def jobs(*pairs):
    return [f"{name} {conclusion}" for name, conclusion in pairs]


FULL_BPF_JOBS = jobs(
    ("bpf-load-build", "success"),
    ("bpf-load-kernels (v6.6.157)", "success"),
    ("bpf-load-kernels (v6.12.111)", "success"),
    ("bpf-load-gate1-kernels (v6.6.157)", "success"),
    ("lib-cells-kernels (v6.6.157)", "success"),
    ("lib-cells-kernels (v6.12.111)", "success"),
    ("bpf-load-host", "success"),
    ("kvm-probe", "success"),
)

FULL_CI_JOBS = jobs(
    ("lint", "success"),
    ("tests", "success"),
    ("contracts-1", "success"),
    ("scripts", "success"),
    ("coverage (rest)", "success"),
    ("coverage (contracts:1/6)", "success"),
    ("coverage-report", "success"),
)

FAST_CI_JOBS = jobs(
    ("lint", "success"),
    ("tests", "success"),
    ("contracts-1", "success"),
    ("scripts", "success"),
    ("coverage (rest)", "skipped"),
    ("coverage-report", "skipped"),
)


def fake_fetch(mapping, calls=None):
    """A fetch(url, jq) serving canned lines; keys select by substring."""
    def fetch(url, jq):
        if calls is not None:
            calls.append(url)
        for key, lines in mapping.items():
            if key in url:
                if isinstance(lines, Exception):
                    raise lines
                return list(lines)
        raise AssertionError(f"unexpected fetch: {url}")
    return fetch


def row_for(part_index, mapping):
    return last_green.part_row(last_green.PARTS[part_index], BRANCH,
                               CURRENT, REPO, fake_fetch(mapping))


class LastGreenTests(unittest.TestCase):
    def test_bpf_matrix_names_green(self):
        row = row_for(4, {"bpf-kernels.yml/runs": runs(("11", "a" * 40, "success")),
                          "runs/11/jobs": FULL_BPF_JOBS})
        self.assertEqual(row.outcome, "green")
        self.assertEqual(row.sha, "a" * 40)

    def test_scan_continues_past_ten_runs(self):
        old = [(str(100 - i), f"{i:040d}", "success") for i in range(10)]
        green = [("5", "b" * 40, "success")]
        mapping = {"upgrade-cells.yml/runs": runs(*(old + green))}
        for run_id, _, _ in old:
            mapping[f"runs/{run_id}/jobs"] = jobs(("upgrade-deb", "skipped"))
        mapping["runs/5/jobs"] = jobs(
            ("package-v072", "success"), ("upgrade-deb", "success"),
            ("upgrade-rpm", "success"), ("report-compat", "success"),
            ("usr-local-shadow-deb", "success"))
        row = row_for(3, mapping)
        self.assertEqual((row.outcome, row.sha), ("green", "b" * 40))

    def test_no_green_run_reports_none_yet(self):
        mapping = {"ci.yml/runs": runs(("21", "c" * 40, "success")),
                   "runs/21/jobs": FAST_CI_JOBS}
        row = row_for(0, mapping)
        self.assertEqual(row.outcome, "none")
        self.assertEqual(
            last_green.format_row(row, BRANCH),
            f"- coverage (ci.yml coverage-report): none yet on {BRANCH}")

    def test_empty_runs_reports_none_yet(self):
        row = row_for(0, {"ci.yml/runs": []})
        self.assertEqual(row.outcome, "none")

    def test_failed_matrix_leg_is_not_green(self):
        bad = jobs(("bpf-load-kernels (v6.6.157)", "success"),
                   ("bpf-load-kernels (v6.12.111)", "failure"),
                   ("bpf-load-gate1-kernels (v6.6.157)", "success"),
                   ("lib-cells-kernels (v6.6.157)", "success"))
        mapping = {"bpf-kernels.yml/runs": runs(("31", "d" * 40, "success"),
                                                ("30", "e" * 40, "success")),
                   "runs/31/jobs": bad,
                   "runs/30/jobs": FULL_BPF_JOBS}
        row = row_for(4, mapping)
        self.assertEqual((row.outcome, row.sha), ("green", "e" * 40))

    def test_failed_run_conclusion_is_not_green(self):
        mapping = {"ci.yml/runs": runs(("41", "f" * 40, "failure")),
                   "runs/41/jobs": FULL_CI_JOBS}
        row = row_for(0, mapping)
        self.assertEqual(row.outcome, "none")

    def test_pull_request_run_is_not_branch_evidence(self):
        mapping = {"ci.yml/runs": runs(("42", "ab" * 20, "success", "pull_request"),
                                       ("43", "cd" * 20, "success", "push")),
                   "runs/42/jobs": FULL_CI_JOBS,
                   "runs/43/jobs": FULL_CI_JOBS}
        row = row_for(0, mapping)
        self.assertEqual((row.outcome, row.sha), ("green", "cd" * 20))

    def test_pull_request_only_is_none_yet(self):
        mapping = {"ci.yml/runs": runs(("44", "ef" * 20, "success", "pull_request")),
                   "runs/44/jobs": FULL_CI_JOBS}
        row = row_for(0, mapping)
        self.assertEqual(row.outcome, "none")

    def test_coverage_report_failure_is_not_green(self):
        bad = jobs(("coverage (rest)", "success"),
                   ("coverage-report", "failure"))
        mapping = {"ci.yml/runs": runs(("51", "ab" * 20, "success")),
                   "runs/51/jobs": bad}
        row = row_for(0, mapping)
        self.assertEqual(row.outcome, "none")

    def test_bare_coverage_name_does_not_count(self):
        # Regression test for the round-1 bug: a job literally named
        # "coverage" must not satisfy the coverage-report predicate.
        misleading = jobs(("coverage", "success"),
                          ("coverage-report", "skipped"))
        mapping = {"ci.yml/runs": runs(("52", "cd" * 20, "success")),
                   "runs/52/jobs": misleading}
        self.assertEqual(row_for(0, mapping).outcome, "none")

    def test_current_run_is_excluded(self):
        mapping = {"ci.yml/runs": runs((CURRENT, "ef" * 20, "success"),
                                       ("53", "12" * 20, "success")),
                   f"runs/{CURRENT}/jobs": FULL_CI_JOBS,
                   "runs/53/jobs": FULL_CI_JOBS}
        row = row_for(0, mapping)
        self.assertEqual((row.outcome, row.sha), ("green", "12" * 20))

    def test_self_tests_need_report_ran(self):
        # scripts green but coverage-report skipped (fast lane): not green.
        row = row_for(1, {"ci.yml/runs": runs(("61", "34" * 20, "success")),
                          "runs/61/jobs": FAST_CI_JOBS})
        self.assertEqual(row.outcome, "none")
        # Both green: green.
        row = row_for(1, {"ci.yml/runs": runs(("62", "56" * 20, "success")),
                          "runs/62/jobs": FULL_CI_JOBS})
        self.assertEqual((row.outcome, row.sha), ("green", "56" * 20))

    def test_packaging_needs_both_modes(self):
        good = jobs(("validate", "success"), ("package-full", "success"),
                    ("package-p0", "success"))
        row = row_for(2, {"package-preview.yml/runs":
                          runs(("71", "78" * 20, "success")),
                          "runs/71/jobs": good})
        self.assertEqual((row.outcome, row.sha), ("green", "78" * 20))
        self.assertEqual(
            last_green.format_row(row, BRANCH),
            "- packaging (package-preview.yml, both modes): last green "
            + "78" * 20)

    def test_packaging_full_only_is_not_green(self):
        full_only = jobs(("validate", "success"), ("package-full", "success"),
                         ("install-test-full", "success"))
        row = row_for(2, {"package-preview.yml/runs":
                          runs(("72", "90" * 20, "success")),
                          "runs/72/jobs": full_only})
        self.assertEqual(row.outcome, "none")

    def test_packaging_p0_only_is_not_green(self):
        p0_only = jobs(("validate", "success"), ("package-p0", "success"),
                       ("install-test-p0", "success"))
        row = row_for(2, {"package-preview.yml/runs":
                          runs(("73", "12" * 20, "success")),
                          "runs/73/jobs": p0_only})
        self.assertEqual(row.outcome, "none")

    def test_upgrade_needs_all_four_gates(self):
        three = jobs(("upgrade-deb", "success"), ("upgrade-rpm", "success"),
                     ("report-compat", "success"),
                     ("usr-local-shadow-deb", "skipped"))
        row = row_for(3, {"upgrade-cells.yml/runs":
                          runs(("81", "ab" * 20, "success")),
                          "runs/81/jobs": three})
        self.assertEqual(row.outcome, "none")

    def test_upgrade_each_gate_load_bearing(self):
        gates = ("upgrade-deb", "upgrade-rpm", "report-compat",
                 "usr-local-shadow-deb")
        for index, missing in enumerate(gates):
            with self.subTest(gate=missing):
                only = jobs(*[(gate, "success" if gate != missing else "skipped")
                               for gate in gates])
                row = row_for(3, {"upgrade-cells.yml/runs":
                                  runs((str(300 + index), "cd" * 20, "success")),
                                  f"runs/{300 + index}/jobs": only})
                self.assertEqual(row.outcome, "none")

    def test_bpf_each_prefix_load_bearing(self):
        legs = {"bpf-load-kernels": ["bpf-load-kernels (v6.6.157)",
                                    "bpf-load-kernels (v6.12.111)"],
                "bpf-load-gate1-kernels": ["bpf-load-gate1-kernels (v6.6.157)"],
                "lib-cells-kernels": ["lib-cells-kernels (v6.6.157)",
                                      "lib-cells-kernels (v6.12.111)"]}
        for index, weak in enumerate(legs):
            with self.subTest(prefix=weak):
                table = [(leg, "failure" if leg in legs[weak] else "success")
                         for prefix in legs.values() for leg in prefix]
                row = row_for(4, {"bpf-kernels.yml/runs":
                                  runs((str(310 + index), "ef" * 20, "success")),
                                  f"runs/{310 + index}/jobs": jobs(*table)})
                self.assertEqual(row.outcome, "none")

    def test_api_error_is_lookup_failed_not_none_yet(self):
        error = last_green.ApiError("gh api exit 22: Not Found")
        mapping = {"ci.yml/runs": error,
                   "package-preview.yml/runs": runs(("91", "cd" * 20, "success")),
                   "runs/91/jobs": jobs(("package-full", "success"),
                                        ("package-p0", "success")),
                   "upgrade-cells.yml/runs": [],
                   "bpf-kernels.yml/runs": []}
        rows = last_green.run_all(BRANCH, CURRENT, REPO, fake_fetch(mapping))
        self.assertEqual(rows[0].outcome, "failed")
        self.assertIn("Not Found", rows[0].reason)
        self.assertEqual(
            last_green.format_row(rows[0], BRANCH),
            "- coverage (ci.yml coverage-report): lookup failed: "
            "gh api exit 22: Not Found")
        self.assertEqual(rows[2].outcome, "green")

    def test_malformed_api_lines_fail_the_row(self):
        row = row_for(0, {"ci.yml/runs": ["not-a-runs-line"]})
        self.assertEqual(row.outcome, "failed")
        self.assertIn("unexpected runs line", row.reason)

    def test_malformed_jobs_lines_fail_the_row(self):
        row = row_for(0, {"ci.yml/runs": runs(("74", "34" * 20, "success")),
                          "runs/74/jobs": ["single-token"]})
        self.assertEqual(row.outcome, "failed")
        self.assertIn("unexpected jobs line", row.reason)

    def test_gh_os_error_is_lookup_failed(self):
        with mock.patch.object(last_green.subprocess, "run") as mocked:
            mocked.side_effect = OSError(2, "No such file or directory")
            with self.assertRaises(last_green.ApiError) as raised:
                last_green.gh_api("http://x", ".jq")
        self.assertIn("gh not runnable", str(raised.exception))

    def test_gh_timeout_is_lookup_failed(self):
        with mock.patch.object(last_green.subprocess, "run") as mocked:
            mocked.side_effect = last_green.subprocess.TimeoutExpired("gh", 60)
            with self.assertRaises(last_green.ApiError) as raised:
                last_green.gh_api("http://x", ".jq")
        self.assertIn("timed out", str(raised.exception))

    def test_gh_call_passes_timeout(self):
        with mock.patch.object(last_green.subprocess, "run") as mocked:
            mocked.return_value = mock.Mock(returncode=0, stdout="", stderr="")
            last_green.gh_api("http://x", ".jq")
        self.assertEqual(mocked.call_args[1].get("timeout"),
                         last_green.GH_TIMEOUT)

    def test_unknown_need_kind_raises(self):
        need = last_green.JobNeed("bogus", "x")
        with self.assertRaises(AssertionError):
            last_green.need_met(need, [])

    def test_runs_fetched_once_per_workflow(self):
        calls = []
        last_green.run_all(
            BRANCH, CURRENT, REPO,
            fake_fetch({"ci.yml/runs": [], "package-preview.yml/runs": [],
                        "upgrade-cells.yml/runs": [],
                        "bpf-kernels.yml/runs": []}, calls))
        runs_calls = [url for url in calls if "/runs?" in url]
        self.assertEqual(len(runs_calls), 4)
        self.assertEqual(len(set(runs_calls)), 4)

    def test_gh_call_paginates(self):
        with mock.patch.object(last_green.subprocess, "run") as mocked:
            mocked.return_value = mock.Mock(returncode=0, stdout="1 s ok\n",
                                            stderr="")
            lines = last_green.gh_api("http://x/runs", ".jq")
        self.assertEqual(lines, ["1 s ok"])
        argv = mocked.call_args[0][0]
        self.assertEqual(argv[:3], ["gh", "api", "--paginate"])

    def test_gh_exit_nonzero_raises(self):
        with mock.patch.object(last_green.subprocess, "run") as mocked:
            mocked.return_value = mock.Mock(returncode=22, stdout="",
                                            stderr="Not Found\n")
            with self.assertRaises(last_green.ApiError) as raised:
                last_green.gh_api("http://x", ".jq")
        self.assertIn("Not Found", str(raised.exception))

    def test_main_writes_rows_and_summary(self):
        fetch = fake_fetch({
            "runs/1/jobs": jobs(("scripts", "success")),
            "runs?branch=": runs(("1", "ff" * 20, "success")),
        })
        with tempfile.TemporaryDirectory() as tmp:
            summary = str(Path(tmp) / "summary.md")
            argv = ["--branch", BRANCH, "--exclude-run", "0", "--repo", REPO,
                    "--run-sha", "abc123", "--run-ref", "refs/heads/dev/v0.7.3",
                    "--run-event", "push", "--summary-file", summary]
            with mock.patch.object(last_green, "gh_api",
                                   side_effect=lambda u, j: fetch(u, j)):
                with mock.patch.object(sys, "argv", ["last-green.py", *argv]):
                    captured = io.StringIO()
                    with mock.patch.object(sys, "stdout", captured):
                        self.assertEqual(last_green.main(), 0)
            text = captured.getvalue()
            self.assertIn("## skipped parts (ci-speed B fast lane)", text)
            self.assertIn("Run abc123 on refs/heads/dev/v0.7.3 (push)", text)
            self.assertEqual(text.count("none yet"), 5)
            self.assertEqual(Path(summary).read_text(encoding="utf-8"), text)


if __name__ == "__main__":
    unittest.main()
