#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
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
import re
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts" / "check-capture-evidence.py"


def load_checker():
    """Load the existing capture vocabulary without running its CLI."""
    spec = importlib.util.spec_from_file_location(
        "fips_capture_evidence_checker", CHECKER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_boundary():
    return load_checker().require_typed_entry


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


def extra_observation_detail(evidence, causes):
    """Report only finite public skip reasons and named loader counters."""
    parts = []
    if "skipped" in causes:
        checker = load_checker()
        reasons = {}
        unknown = 0
        for item in evidence.get("skipped", []):
            try:
                checker.bounded_skip(item)
            except AssertionError:
                unknown += 1
                continue
            reason = item["reason"]
            if reason != checker.NULL_POINTER_REASON:
                reasons[reason] = reasons.get(reason, 0) + 1
        parts.append("skip_reasons=" + json.dumps(reasons, sort_keys=True))
        if unknown:
            parts.append("unrecognized_skip_rows=%d" % unknown)
    if "loader_discovery" in causes:
        loader = evidence.get("loader_discovery", {})
        timing = ("known_pre_relocation", "unproven", "none", "pause_protected",
                  "qualified_pre_constructor")
        groups = (("", ("hits", "benign_hits", "state_read_failures")),
                  ("strategies", ("dlopen_return", "unavailable", "debug_state_every_hit")),
                  ("dlopen_timing", timing), ("initial_set_timing", timing),
                  ("initial_set_capture", ("none", "eligible", "pause_protected")))
        for group, fields in groups:
            values = loader.get(group, {}) if group else loader
            for field in fields:
                value = values.get(field)
                if type(value) is int and 0 <= value < 2**64:
                    parts.append("%s%s=%d" % (group + "." if group else "", field, value))
    return "; ".join(parts)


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
        provenance = extra_observation_detail(evidence, observation.get("causes", []))
        if provenance:
            problems.append(provenance)
    attribution = gaps.get("attribution", {})
    # The unattested slot is a gap only when its function was called.
    wanted_attribution = list(NSS_ATTRIBUTION_CAUSES)
    doubts = evidence.get("calls_behind_doubts")
    if isinstance(doubts, dict) and doubts.get("unread_calls") == 0:
        wanted_attribution.remove("semantic_unverified_slots")
    if attribution.get("status") != "withheld" or \
            sorted(attribution.get("causes", [])) != wanted_attribution:
        problems.append("attribution gap is %r, want withheld %r" %
                        (attribution, wanted_attribution))
    semantics = gaps.get("semantics")
    if (not isinstance(semantics, dict) or semantics.get("status") != "complete"
            or semantics.get("causes") != []):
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


# certutil -K on the owned, one-key FIPS DB, with LC_ALL=C. Match a
# full key row, not a diagnostic containing the nickname. Never print
# or persist the identifier in the qualification receipt.
FIXTURE_KEY_ROW = re.compile(
    r"[ \t]*<[ \t]*[0-9]+>[ \t]+rsa[ \t]+[0-9a-fA-F]{40}[ \t]+"
    r"(?:NSS [^:\r\n]{1,96}:)?fips-cell-key[ \t]*")


def judge_certutil(report, listing, softokn_path):
    if len(listing) > 16384:
        return False, "listing too large"
    if not any(FIXTURE_KEY_ROW.fullmatch(line) for line in listing.splitlines()):
        return False, "fixture key not listed"
    checker = load_checker()
    try:
        checker.require_typed_entry(report)
    except AssertionError:
        return False, "not a typed capture"
    if report.get("schema") != checker.PROFILE_SCHEMA:
        return False, "not a profile capture"
    try:
        pin = runpy.run_path(str(ROOT / "scripts/mapped-provider-pin.py"))["pin"](softokn_path)
    except (OSError, ValueError):
        return False, "provider pin unavailable"
    owner = {key: pin[key] for key in ("dev", "ino", "sha256")}
    active = set()
    observed_find = False
    for row in report["functions"]:
        if not row["calls"]:
            continue
        module = row.get("module")
        for name in row["names"]:
            key = (json.dumps(module, sort_keys=True), name)
            if key in active:
                return False, "duplicate active provider/name route"
            active.add(key)
        if (row["names"] == ["C_FindObjects"] and not row["aliased"]
                and module == owner
                and row.get("module_unresolved") is False and row.get("module_ambiguous") is False):
            observed_find = True
    if not observed_find:
        return False, "no external C_FindObjects on pinned provider"
    return True, "fixture key listed, observed pinned C_FindObjects, no duplicate active routes"


def main(argv):
    if len(argv) == 4 and argv[0] == "--certutil":
        try:
            with open(argv[1], encoding="utf-8") as source:
                report = json.load(source)
            with open(argv[2], encoding="utf-8") as source:
                listing = source.read(16385)
            passed, detail = judge_certutil(report, listing, argv[3])
        except (OSError, ValueError):
            passed, detail = False, "missing or unparsable certutil input"
        print(("PASS (%s)" if passed else "FAIL: %s") % detail)
        return 0 if passed else 1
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
            "REPORT_JSON | --certutil REPORT_JSON LISTING SOFTOKN")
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
