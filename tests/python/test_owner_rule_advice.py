# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Gate suite for the owner-rule steering-phrase lint.

Clean-tree positive plus one killing test per forbidden shape:
host/machine adjectives, capture-without, or-cgroup, or-pid,
or-run, or-under-run, standalone under-run advice, Fix and
Workaround scope routing. Planted sentences are refused through the
checker's own matcher and, for file:line plus multi-line
normalization, through a temp tree.
"""
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "check-owner-rule-advice.py"


def load_checker():
    spec = importlib.util.spec_from_file_location(
        "owner_rule_advice_checker", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_checker(*args, cwd=ROOT):
    return subprocess.run(
        [sys.executable, "-I", str(CHECKER), *args],
        capture_output=True,
        text=True,
        cwd=cwd,
    )


class OwnerRuleAdvice(unittest.TestCase):
    def test_clean_tree_passes(self):
        proc = run_checker()
        self.assertEqual(
            proc.returncode, 0,
            msg=(proc.stdout[-4000:] + "\n" + proc.stderr[-2000:]),
        )
        self.assertIn("clean", proc.stdout)

    def _refuses(self, sentence, kind):
        checker = load_checker()
        kinds = checker.violations_in_sentence(sentence)
        self.assertIn(kind, kinds, msg=f"{sentence!r} -> {kinds}")

    def _accepts(self, sentence):
        checker = load_checker()
        self.assertEqual(checker.violations_in_sentence(sentence), [],
                         msg=sentence)

    def test_host_adjective_refused(self):
        self._refuses(
            "The fix is a boot-policy change or another host, "
            "not a p11scope flag.",
            "host-adjective")

    def test_capture_without_refused(self):
        self._refuses(
            "Capture on a host without Secure Boot for exact results.",
            "capture-without")

    def test_or_cgroup_refused(self):
        self._refuses(
            "Capture with `inventory --system` (or `--cgroup`) "
            "for short-lived processes.",
            "or-cgroup")

    def test_or_pid_refused(self):
        self._refuses(
            "Use --system, or --pid for exact results.",
            "or-pid")

    def test_or_run_refused(self):
        self._refuses(
            "Capture such workloads with `inventory --system`, or run "
            "the leaf command under `run`.",
            "or-run")

    def test_or_under_run_refused(self):
        self._refuses(
            "Capture with --system or under `run` for short-lived "
            "processes.",
            "or-under-run")

    def test_standalone_under_run_advice_refused(self):
        self._refuses(
            "Capture the leaf command under `run` for exact results.",
            "under-run")

    def test_run_led_under_run_benefit_refused(self):
        self._refuses(
            "Run the leaf command under `run` for exact results.",
            "under-run")

    def test_fix_scope_refused(self):
        self._refuses(
            "Fix: capture as root on the host and re-check with "
            "`doctor`.",
            "fix-workaround-scope")

    def test_workaround_scope_refused(self):
        self._refuses(
            "Workaround: run `--command doctor` on the target host.",
            "fix-workaround-scope")

    def test_multiline_sentence_refused_with_file_line(self):
        with tempfile.TemporaryDirectory(
                prefix="owner-advice-neg-") as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "probe.md").write_text(
                "# Probe\n\nFor an offline build place archives first, or\n"
                "run `python3 probe.py` for exact results.\n",
                encoding="utf-8")
            (root / "README.md").write_text("# R\n", encoding="utf-8")
            (root / "CHANGELOG.md").write_text("# C\n", encoding="utf-8")
            proc = run_checker("--root", str(root), cwd=ROOT)
            self.assertNotEqual(proc.returncode, 0, msg=proc.stdout)
            self.assertIn("docs/probe.md:3", proc.stdout)
            self.assertIn("[or-run]", proc.stdout)

    def test_under_run_advice_refused_with_file_line(self):
        with tempfile.TemporaryDirectory(
                prefix="owner-advice-under-") as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "probe.md").write_text(
                "# Probe\n\nCapture the leaf command under `run`\n"
                "for exact results.\n",
                encoding="utf-8")
            (root / "README.md").write_text("# R\n", encoding="utf-8")
            (root / "CHANGELOG.md").write_text("# C\n", encoding="utf-8")
            proc = run_checker("--root", str(root), cwd=ROOT)
            self.assertNotEqual(proc.returncode, 0, msg=proc.stdout)
            self.assertIn("docs/probe.md:3", proc.stdout)
            self.assertIn("[under-run]", proc.stdout)

    def test_under_run_facts_pass(self):
        self._accepts(
            "Firefox client-certificate calls can be missing or "
            "incomplete under `run`.")
        self._accepts(
            "Under `run`, an exhausted budget hands a live child back "
            "running and exits 0.")

    def test_fenced_code_block_not_flagged(self):
        checker = load_checker()
        text = ("# Probe\n\n```\nNext: choose --pid <PID> or --cgroup "
                "<PATH> to assess a target scope.\n```\n")
        found = []
        for seg_text, _line in checker.segments(
                checker.strip_fences(text)):
            for sent in checker.split_sentences(seg_text):
                found.extend(checker.violations_in_sentence(sent))
        self.assertEqual(found, [])

    def test_requirement_facts_pass(self):
        self._accepts(
            "Live capture requires root (`sudo p11scope ...`) or the "
            "documented capability set; `doctor` reports whether the "
            "invoking identity holds it.")
        self._accepts(
            "No p11scope flag overrides a restrictive boot policy; "
            "Secure Boot lockdown can refuse live capture.")
        self._accepts(
            "Exact `--pid` scope observes only the named process, "
            "never descendants.")
        self._accepts(
            "`inventory --system` and cgroup scope include short-lived "
            "processes; owned `run` scope includes the started "
            "command's tree.")


if __name__ == "__main__":
    unittest.main()
