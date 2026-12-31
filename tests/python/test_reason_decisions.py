# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Every filed reason is accepted or refused by name, per judging script.

Each script that judges reports carries explicit ACCEPT/REFUSE name
lists per judgment mode (see docs/schema/reasons-v3.json for the
filed vocabulary). A reason in neither list fails here: add it where
it belongs. The lists must be literal (no derivation hides a missing
decision), must name only filed reasons, must not overlap, and must
cover every reason valid in each judged kind; the accept side must
match the rows the script actually names, and refused rows must
actually fail where a single judgment entry exists.

Run: python3 -I tests/python/test_reason_decisions.py -v
"""

import ast
import runpy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "browser"))
import report_reasons
from _loader import load_path

CHECKER = runpy.run_path(str(ROOT / "scripts/check-capture-evidence.py"))
ORACLE = runpy.run_path(str(ROOT / "scripts/public-cli-oracle.py"))
CELL_COMPARE = runpy.run_path(str(ROOT / "scripts/ci/pkcs11_check_cell_compare.py"))
E16 = runpy.run_path(str(ROOT / "scripts/qualify-e16-surfaces.py"))
STOPPED = load_path(ROOT / "scripts/capture-stopped-canary.py", "capture_stopped_canary")
import oracle as BROWSER

# (script, kind, accept-list attribute, refuse-list attribute). Modes
# shared across kinds reuse the same lists; the test checks each kind.
POINTS = (
    ("scripts/check-capture-evidence.py", "run", "CHECKER_ORDINARY_ACCEPT_NAMES",
     "CHECKER_ORDINARY_REFUSE_NAMES"),
    ("scripts/check-capture-evidence.py", "profile", "CHECKER_ORDINARY_ACCEPT_NAMES",
     "CHECKER_ORDINARY_REFUSE_NAMES"),
    ("scripts/check-capture-evidence.py", "trace", "CHECKER_ORDINARY_ACCEPT_NAMES",
     "CHECKER_ORDINARY_REFUSE_NAMES"),
    ("scripts/check-capture-evidence.py", "metrics", "CHECKER_ORDINARY_ACCEPT_NAMES",
     "CHECKER_ORDINARY_REFUSE_NAMES"),
    ("scripts/check-capture-evidence.py", "profile", "CHECKER_CANARY_ACCEPT_NAMES",
     "CHECKER_CANARY_REFUSE_NAMES"),
    ("scripts/check-capture-evidence.py", "trace", "CHECKER_CANARY_ACCEPT_NAMES",
     "CHECKER_CANARY_REFUSE_NAMES"),
    ("scripts/check-capture-evidence.py", "metrics", "CHECKER_CANARY_METRICS_ACCEPT_NAMES",
     "CHECKER_CANARY_METRICS_REFUSE_NAMES"),
    ("scripts/public-cli-oracle.py", "metrics", "ORACLE_METRICS_ACCEPT_NAMES",
     "ORACLE_METRICS_REFUSE_NAMES"),
    ("scripts/public-cli-oracle.py", "run", "ORACLE_PROFILE_MODE_ACCEPT_NAMES",
     "ORACLE_PROFILE_MODE_REFUSE_NAMES"),
    ("scripts/public-cli-oracle.py", "profile", "ORACLE_PROFILE_MODE_ACCEPT_NAMES",
     "ORACLE_PROFILE_MODE_REFUSE_NAMES"),
    ("scripts/public-cli-oracle.py", "trace", "ORACLE_PROFILE_MODE_ACCEPT_NAMES",
     "ORACLE_PROFILE_MODE_REFUSE_NAMES"),
    ("tests/fixtures/browser/oracle.py", "run", "BROWSER_ACCEPT_NAMES",
     "BROWSER_REFUSE_NAMES"),
    ("scripts/ci/pkcs11_check_cell_compare.py", "run", "CELL_COMPARE_ACCEPT_NAMES",
     "CELL_COMPARE_REFUSE_NAMES"),
    ("scripts/qualify-e16-surfaces.py", "profile", "E16_ACCEPT_NAMES",
     "E16_REFUSE_NAMES"),
    ("scripts/capture-stopped-canary.py", "run", "STOPPED_ACCEPT_NAMES",
     "STOPPED_REFUSE_NAMES"),
)

NAMESPACES = {
    "scripts/check-capture-evidence.py": CHECKER,
    "scripts/public-cli-oracle.py": ORACLE,
    "tests/fixtures/browser/oracle.py": BROWSER.__dict__,
    "scripts/ci/pkcs11_check_cell_compare.py": CELL_COMPARE,
    "scripts/qualify-e16-surfaces.py": E16,
    "scripts/capture-stopped-canary.py": STOPPED.__dict__,
}


def literal_names(path, attr):
    """The names a decision list holds, resolved only through literal
    tuples and their concatenations (anything derived fails)."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    assigns = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigns.setdefault(target.id, node.value)

    def resolve(value, seen):
        if isinstance(value, (ast.Tuple, ast.List)):
            names = []
            for element in value.elts:
                if not isinstance(element, ast.Constant) or not isinstance(element.value, str):
                    raise AssertionError(f"{path}:{attr}: not a literal name: {ast.dump(element)}")
                names.append(element.value)
            return names
        if isinstance(value, ast.Name):
            if value.id in seen or value.id not in assigns:
                raise AssertionError(f"{path}:{attr}: bad reference: {value.id}")
            return resolve(assigns[value.id], seen | {value.id})
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
            return resolve(value.left, seen) + resolve(value.right, seen)
        raise AssertionError(f"{path}:{attr}: derived, not literal: {ast.dump(value)[:120]}")

    return resolve(assigns[attr], {attr})


class ReasonDecisionTests(unittest.TestCase):
    def test_every_valid_reason_has_a_decision(self):
        for script, kind, accept_attr, refuse_attr in POINTS:
            namespace = NAMESPACES[script]
            accept = set(namespace[accept_attr])
            refuse = set(namespace[refuse_attr])
            for name in sorted(accept | refuse):
                self.assertIn(name, report_reasons.names(),
                              f"{script}: {accept_attr}/{refuse_attr} names an unfiled reason {name}")
            overlap = sorted(accept & refuse)
            self.assertEqual(overlap, [],
                             f"{script}: {overlap} is both accepted and refused")
            for name in sorted(report_reasons.valid_for(kind) - accept - refuse):
                self.fail(f"No decision for {name} in {script} for {kind} reports: "
                          f"add it to {accept_attr} (a report carrying it can pass) or "
                          f"{refuse_attr} (it fails).")

    def test_decision_lists_are_literal(self):
        seen = set()
        for script, _, accept_attr, refuse_attr in POINTS:
            for attr in (accept_attr, refuse_attr):
                if (script, attr) in seen:
                    continue
                seen.add((script, attr))
                resolved = literal_names(ROOT / script, attr)
                self.assertEqual(list(NAMESPACES[script][attr]), resolved, (script, attr))

    def test_checker_families_match_their_texts(self):
        pairs = (
            ("ENTRY_REASON_NAMES", CHECKER["ENTRY_REASONS"]),
            ("DISCOVERY_REASON_NAMES", CHECKER["DISCOVERY_REASONS"]),
            ("RUN_TREE_REASON_NAMES", CHECKER["RUN_TREE_REASONS"]),
            ("LEARNED_REASON_NAMES", CHECKER["LEARNED_SKIP_REASONS"]),
            ("METRICS_REASON_NAMES", CHECKER["METRICS_SKIP_REASONS"]),
            ("COVERAGE_REASON_NAMES", CHECKER["COVERAGE_RETIRED_REASONS"]),
            ("PAUSE_REASON_NAMES", CHECKER["PAUSE_ARM_FAILED_REASONS"]),
            ("MEMBER_STOP_REASON_NAMES", CHECKER["MEMBER_STOP_UNAVAILABLE_REASONS"]),
            ("HANDOFF_REASON_NAMES", CHECKER["HANDOFF_REASONS"]),
            ("CAPTURE_START_REASON_NAMES", CHECKER["CAPTURE_START_REASONS"]),
            ("LAST_LOOK_REASON_NAMES", set().union(*CHECKER["LAST_LOOK_REASONS_BY_SUBJECT"].values())),
        )
        for attr, texts in pairs:
            self.assertEqual({report_reasons.text(name) for name in CHECKER[attr]},
                             set(texts), attr)
        self.assertEqual(set(CHECKER["CHECKER_ORDINARY_ACCEPT_NAMES"]),
                         set(report_reasons.names()))

    def test_checker_canary_accept_matches_its_pins(self):
        nondiscovery = set(report_reasons.names()) - {
            name for name in CHECKER["DISCOVERY_REASON_NAMES"]}
        nondiscovery_texts = {report_reasons.text(name) for name in nondiscovery}
        pin = CHECKER["CANARY_DISCOVERY_SKIP"]["reason"]
        self.assertEqual(
            {report_reasons.text(name) for name in CHECKER["CHECKER_CANARY_ACCEPT_NAMES"]},
            nondiscovery_texts | {pin})
        metrics_pin = CHECKER["CANARY_LIST_NOT_SEEN_SKIP"]["reason"]
        self.assertEqual(
            {report_reasons.text(name) for name in CHECKER["CHECKER_CANARY_METRICS_ACCEPT_NAMES"]},
            nondiscovery_texts | {pin, metrics_pin})

    def test_checker_canary_refuse_is_every_nonpin_discovery_reason(self):
        discovery = set(CHECKER["DISCOVERY_REASON_NAMES"])
        self.assertEqual(
            set(CHECKER["CHECKER_CANARY_REFUSE_NAMES"]),
            discovery - {"DISCOVERY_UNAVAILABLE"},
            "CHECKER_CANARY_REFUSE_NAMES must name every non-categorical discovery "
            "reason: add the missing name there (canary profile/trace lanes refuse it).")
        self.assertEqual(
            set(CHECKER["CHECKER_CANARY_METRICS_REFUSE_NAMES"]),
            discovery - {"DISCOVERY_UNAVAILABLE", "LIST_NOT_SEEN_REASON"},
            "CHECKER_CANARY_METRICS_REFUSE_NAMES must name every non-categorical "
            "discovery reason: add the missing name there (canary metrics lanes refuse it).")

    def test_oracle_accept_matches_its_named_rows(self):
        rows = ("DISCLOSABLE_DISCOVERY_SKIP", "LIST_NOT_SEEN_SKIP",
                "METRICS_SHORT_LIVED_SKIP", "LEARNED_UNAVAILABLE_SKIP",
                "LEARNED_FIRST_USE_SKIP", "LEARNED_TABLE_LATE_SKIP",
                "LEARNED_REFUSED_SKIP")
        named = ({ORACLE[key]["reason"] for key in rows} | {ORACLE["NULL_POINTER_REASON"]}
                 | set(ORACLE["LATE_PROGRAM_REASONS"].values()))
        self.assertEqual(
            {report_reasons.text(name) for name in ORACLE["ORACLE_METRICS_ACCEPT_NAMES"]},
            named)
        profile_named = named - {ORACLE["LIST_NOT_SEEN_SKIP"]["reason"],
                                 ORACLE["METRICS_SHORT_LIVED_SKIP"]["reason"]}
        self.assertEqual(
            {report_reasons.text(name) for name in ORACLE["ORACLE_PROFILE_MODE_ACCEPT_NAMES"]},
            profile_named)

    def test_oracle_named_rows_are_used(self):
        tree = ast.parse((ROOT / "scripts/public-cli-oracle.py").read_text(encoding="utf-8"))
        loads = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                loads[node.id] = loads.get(node.id, 0) + 1
        for key in ("DISCLOSABLE_DISCOVERY_SKIP", "LIST_NOT_SEEN_SKIP",
                    "METRICS_SHORT_LIVED_SKIP", "LEARNED_UNAVAILABLE_SKIP",
                    "LEARNED_FIRST_USE_SKIP", "LEARNED_TABLE_LATE_SKIP",
                    "LEARNED_REFUSED_SKIP", "NULL_POINTER_REASON",
                    "LATE_PROGRAM_REASONS"):
            self.assertGreaterEqual(loads.get(key, 0), 1, f"{key} is never used")

    def test_browser_accept_matches_its_named_rows(self):
        named = (set(BROWSER.STRUCTURAL_SKIPPED_REASONS)
                 | {BROWSER.EXIT_RESCAN_REASON, BROWSER.MID_FLIGHT_REASON}
                 | set(BROWSER.RUN_FLOOR_LEARNED_REASONS))
        self.assertEqual(
            {report_reasons.text(name) for name in BROWSER.BROWSER_ACCEPT_NAMES}, named)

    def test_cell_compare_accept_matches_its_shapes(self):
        named = {reason for _, _, _, skipped in CELL_COMPARE["EXPECTED_TERMINAL"].values()
                 for _, reason in skipped}
        named |= {CELL_COMPARE["EXIT_RESCAN_REASON"]}
        self.assertEqual(
            {report_reasons.text(name) for name in CELL_COMPARE["CELL_COMPARE_ACCEPT_NAMES"]},
            named)

    def test_e16_and_stopped_lists_match_their_claims(self):
        self.assertIn("TABLE_UNAVAILABLE", E16["E16_ACCEPT_NAMES"])
        self.assertEqual(set(E16["E16_ACCEPT_NAMES"]), report_reasons.valid_for("profile"))
        self.assertEqual(set(STOPPED.STOPPED_REFUSE_NAMES),
                         {"MEMBER_STOP_UNAVAILABLE_REASON"})
        self.assertEqual(report_reasons.text("MEMBER_STOP_UNAVAILABLE_REASON"),
                         STOPPED.MEMBER_STOP_UNAVAILABLE_REASON)
        self.assertEqual(set(STOPPED.STOPPED_ACCEPT_NAMES),
                         report_reasons.valid_for("run") - {"MEMBER_STOP_UNAVAILABLE_REASON"})

    def test_checker_canary_refusals_actually_fail(self):
        cases = (
            ("CHECKER_CANARY_REFUSE_NAMES", False),
            ("CHECKER_CANARY_METRICS_REFUSE_NAMES", True),
        )
        for attr, metrics in cases:
            for name in CHECKER[attr]:
                row = {"name": CHECKER["DISCOVERY_SUBJECT"],
                       "reason": report_reasons.text(name)}
                with self.assertRaises(AssertionError, msg=name):
                    CHECKER["exact_canary_discovery_skips"]({"skipped": [row]}, metrics=metrics)
        pin = dict(CHECKER["CANARY_DISCOVERY_SKIP"])
        self.assertEqual(CHECKER["exact_canary_discovery_skips"]({"skipped": [pin]}), 1)
        seen = dict(CHECKER["CANARY_LIST_NOT_SEEN_SKIP"])
        self.assertEqual(
            CHECKER["exact_canary_discovery_skips"]({"skipped": [seen]}, metrics=True), 1)

    def test_browser_refusals_actually_fail(self):
        for name in BROWSER.BROWSER_REFUSE_NAMES:
            entry = report_reasons.load()[name]
            for subject in entry["subjects"]:
                row = {"name": subject, "reason": entry["text"]}
                report = {"evidence": {"skipped": [row]}}
                self.assertNotEqual(BROWSER.check_skipped_structural(report), [],
                                    (name, subject))
                self.assertNotEqual(BROWSER.check_skipped_run_floor(report), [],
                                    (name, subject))
        structural = ("NULL_POINTER_REASON", "DISCOVERY_UNAVAILABLE",
                      "EXIT_RESCAN_PUBLIC_REASON")
        for name in BROWSER.BROWSER_ACCEPT_NAMES:
            entry = report_reasons.load()[name]
            row = {"name": entry["subjects"][0], "reason": entry["text"]}
            report = {"evidence": {"skipped": [row], "exit_rescan_list": [],
                                   "exit_rescan_list_dropped": 0,
                                   "exit_rescan_processes": 0}}
            if name in structural:
                self.assertEqual(BROWSER.check_skipped_structural(report), [], name)
            self.assertEqual(BROWSER.check_skipped_run_floor(report), [], name)


if __name__ == "__main__":
    unittest.main()
