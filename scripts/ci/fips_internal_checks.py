#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Internal-count split checks for the NSS FIPS double-count cell.

scripts/fips-double-count-cell.sh reruns its FC-table workload with
`--count-internal-calls`. Before the split totals are accepted, the real
producer document must pass through the same typed capture-evidence
boundary used by the capture lanes (`require_typed_entry` in
scripts/check-capture-evidence.py). The split check then pins the parts
the boundary cannot know were enabled: every row carries
`internal_calls`, `layer_totals.internal.calls` is exactly their sum,
and the total is nonzero so NSS nesting was actually observed.

The same helper judges the typed completeness of every driver run
(`--completeness`). NSS softokn can never read COMPLETE: it publishes
three vendor interfaces the observer does not decode
(`observation: vendor_interfaces`), and the manifest, made from the
unconfigured module, lists only the C tables while the scan also finds
the FC tables (`attribution: discovery_conflicts`, with the slot the
conflict leaves unattested, `semantic_unverified_slots`). The check
pins exactly that typed shape and nothing else: any other gap cause,
unobserved-window reason or retired slot fails it.

Pure stdlib. Suite: tests/python/test_evidence_boundary.py.
"""

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts" / "check-capture-evidence.py"


def load_boundary():
    """Load the capture checker's typed entry without running its CLI."""
    spec = importlib.util.spec_from_file_location(
        "fips_capture_evidence_checker", CHECKER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.require_typed_entry


def _one_line(value):
    """A JSON-record-safe one-line detail (the shell writes typed rows)."""
    collapsed = " ".join(str(value).split())
    return json.dumps(collapsed, ensure_ascii=True)[1:-1]


def judge_internal_split(report, boundary=None):
    """Return (passed, detail) for one --count-internal-calls report.

    The boundary runs first and exactly once. Its absence cannot be
    compensated for by the consistency checks: an over-wide or mistyped
    producer document is never a valid internal-count capture.
    """
    if boundary is None:
        boundary = load_boundary()
    try:
        boundary(report)
    except AssertionError as error:
        return False, "capture evidence boundary: " + _one_line(error)

    problems = []
    rows = report.get("functions", [])
    missing = [index for index, row in enumerate(rows)
               if "internal_calls" not in row]
    if missing:
        problems.append(
            "%d/%d rows lack internal_calls" % (len(missing), len(rows)))
    total = sum(row.get("internal_calls", 0) for row in rows)
    layer = report.get("layer_totals", {}).get("internal", {}).get("calls")
    if layer is None:
        problems.append("layer_totals.internal.calls missing")
    elif layer != total:
        problems.append(
            "layer_totals.internal.calls=%d, rows sum to %d" % (layer, total))
    if total == 0:
        problems.append("no internal calls observed: nesting not provable")
    if problems:
        return False, "; ".join(problems)
    return True, "evidence boundary, internal=%d" % total


NSS_OBSERVATION_CAUSES = ["vendor_interfaces"]
NSS_ATTRIBUTION_CAUSES = ["discovery_conflicts", "semantic_unverified_slots"]
NSS_VENDOR_INTERFACES = 3


def judge_nss_completeness(report):
    """Return (passed, detail): the exact typed PARTIAL shape of NSS FIPS."""
    evidence = report.get("evidence", {})
    gaps = evidence.get("gap_classes", {})
    problems = []
    if evidence.get("completeness") != "PARTIAL":
        problems.append("completeness is %r, want PARTIAL" %
                        (evidence.get("completeness"),))
    observation = gaps.get("observation", {})
    if observation.get("status") != "lossy" or \
            sorted(observation.get("causes", [])) != NSS_OBSERVATION_CAUSES:
        problems.append("observation gap is %r, want lossy %r" %
                        (observation, NSS_OBSERVATION_CAUSES))
    attribution = gaps.get("attribution", {})
    if attribution.get("status") != "withheld" or \
            sorted(attribution.get("causes", [])) != NSS_ATTRIBUTION_CAUSES:
        problems.append("attribution gap is %r, want withheld %r" %
                        (attribution, NSS_ATTRIBUTION_CAUSES))
    semantics = gaps.get("semantics")
    if not isinstance(semantics, dict) or semantics.get("status") != "complete" or semantics.get("causes") != []:
        problems.append("semantics gap is %r, want complete with no causes" %
                        (semantics,))
    if gaps.get("settlement") != "proven" or gaps.get("open_calls") != 0:
        problems.append("settlement %r with %r open calls, want proven/0" %
                        (gaps.get("settlement"), gaps.get("open_calls")))
    for key, want in (("vendor_interfaces", NSS_VENDOR_INTERFACES),
                      ("discovery_conflicts", 1),
                      ("coverage_retired_slots", 0),
                      ("learned_proof_gaps", 0)):
        if evidence.get(key) != want:
            problems.append("%s is %r, want %d" % (key, evidence.get(key), want))
    for module in evidence.get("discovery", []):
        reasons = [window.get("reason")
                   for window in module.get("unobserved_windows", [])]
        if reasons != ["pre_attach"]:
            problems.append("%s windows %r, want ['pre_attach']" %
                            (module.get("path"), reasons))
    if not evidence.get("discovery"):
        problems.append("no discovery record")
    if problems:
        return False, "; ".join(problems)
    return True, "PARTIAL with exactly the NSS typed gaps"


def main(argv):
    if len(argv) == 2 and argv[0] == "--completeness":
        try:
            with open(argv[1], encoding="utf-8") as source:
                report = json.load(source)
        except (OSError, ValueError):
            passed, detail = False, "missing or unparsable observer doc"
        else:
            passed, detail = judge_nss_completeness(report)
        print(("PASS (%s)" if passed else "FAIL: %s") % detail)
        return 0 if passed else 1
    if len(argv) != 2 or argv[0] != "--judge":
        raise SystemExit(
            "usage: fips_internal_checks.py --judge|--completeness "
            "REPORT_JSON")
    try:
        with open(argv[1], encoding="utf-8") as source:
            report = json.load(source)
    except (OSError, ValueError):
        passed, detail = False, "missing or unparsable observer doc"
    else:
        passed, detail = judge_internal_split(report)
    if passed:
        print("PASS (%s)" % detail)
        return 0
    print("FAIL: " + detail)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
