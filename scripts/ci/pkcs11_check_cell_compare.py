#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Compare pkcs11-check legs for the CI cell (scripts/ci/pkcs11-check-cell.sh).

Three legs run the same pkcs11-check selection against fresh SoftHSM tokens:
(a) alone, (b) under `p11scope run` (default, no manifest), (c) under
`p11scope run --manifest`. This helper judges the hard checks:

- identical pkcs11-check result sets across a/b/c (summary counts, per-unit
  statuses and return codes, and per-test when=call outcomes from
  report.jsonl);
- observer clean (exits match the base leg, observed.json valid v3);
- leg (c) oracle subset (teardown rv-trace calls ⊆ captured counts);
- leg (b) default coverage vs the cell's floor (1.0 since the owner's
  2026-11-15 exact-accounting ruling: every oracle call observed), or a
  named expected-failure when slot exhaustion blinds the default capture.

It writes results.jsonl (four cells) and summary.txt, prints details, and
exits 0 when every qualified row passes, 1 when a qualified check fails,
2 on harness errors. PINs never appear in outputs.
"""

import argparse
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path


def _load_evidence_checker():
    path = Path(__file__).resolve().parents[1] / "check-capture-evidence.py"
    spec = importlib.util.spec_from_file_location(
        "check_capture_evidence", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


try:
    _EVIDENCE = _load_evidence_checker()
    _EVIDENCE_LOAD_ERROR = None
except Exception as error:  # fail closed in the terminal check below
    _EVIDENCE = None
    _EVIDENCE_LOAD_ERROR = error

PINNED_VERSION = "0.3.1"
# Suffix of the known oracle-side misattribution node (docs/notes/phase4-oracle.md):
# test_v32_interface_negotiated carries test_v30's trace. Matched by suffix so
# venv and source-checkout prefixes both work.
MISATTRIBUTED_SUFFIX = (
    "test_interface.py::TestInterfaceV32::test_v32_interface_negotiated"
)
# Summary keys compared exactly; child_crash/child_timeout are recorded but
# not gated (v070 showed 3 vs 2 with identical outcome sets).
SUMMARY_KEYS = (
    "passed", "failed", "skipped", "xfailed", "xpassed", "error",
    "crashed", "timeout", "crash_limited", "total", "incomplete",
)
COUNT_KEYS = (
    "passed", "failed", "skipped", "xfailed", "xpassed", "error",
    "crashed", "timeout", "crash_limited",
)


def fail(message):
    print(f"pkcs11_check_cell_compare: {message}", file=sys.stderr)
    return 2


def load_json(path, what):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SystemExit(f"missing {what}: {path}")
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"cannot read {what} {path}: {error}")


def normalize_nodeid(nodeid):
    """Strip the venv/checkout prefix, keeping from testcases/ on."""
    marker = "testcases/"
    at = nodeid.find(marker)
    if at >= 0:
        return nodeid[at:]
    return nodeid.rsplit("/", 1)[-1]


def call_outcomes(report_path):
    """{normalized nodeid: outcome} for when=call TestReports."""
    outcomes = {}
    with open(report_path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            if record.get("$report_type") != "TestReport":
                continue
            if record.get("when") != "call":
                continue
            nodeid = normalize_nodeid(str(record.get("nodeid", "")))
            outcomes[nodeid] = str(record.get("outcome", ""))
    return outcomes


def compare_outcomes(base, other):
    only_base = sorted(set(base) - set(other))
    only_other = sorted(set(other) - set(base))
    diff = sorted(
        node for node in set(base) & set(other) if base[node] != other[node]
    )
    return only_base, only_other, diff


def unit_map(results):
    """{basename(target): (status, counts tuple, returncode)} per unit."""
    units = {}
    for unit in results.get("units", []):
        target = str(unit.get("target", ""))
        name = target.rsplit("/", 1)[-1]
        counts = tuple(int(unit.get("counts", {}).get(key, 0)) for key in COUNT_KEYS)
        units[name] = (str(unit.get("status", "")), counts, unit.get("returncode"))
    return units


def compare_results(base_path, other_path, label):
    """Compare two results.json files; return (ok, detail, info)."""
    base = load_json(base_path, f"{label} base results")
    other = load_json(other_path, f"{label} other results")
    problems = []
    # Pinned framework version on both sides.
    for name, doc in (("base", base), ("other", other)):
        version = doc.get("provenance", {}).get("framework", {}).get("version")
        if version != PINNED_VERSION:
            problems.append(f"{name} framework version {version!r} != {PINNED_VERSION}")
    base_summary = base.get("summary", {})
    other_summary = other.get("summary", {})
    for key in SUMMARY_KEYS:
        if base_summary.get(key) != other_summary.get(key):
            problems.append(
                f"summary {key}: base {base_summary.get(key)!r} != "
                f"other {other_summary.get(key)!r}"
            )
    base_units = unit_map(base)
    other_units = unit_map(other)
    if set(base_units) != set(other_units):
        missing = sorted(set(base_units) - set(other_units))
        extra = sorted(set(other_units) - set(base_units))
        if missing:
            problems.append(f"units only in base: {', '.join(missing[:5])}")
        if extra:
            problems.append(f"units only in other: {', '.join(extra[:5])}")
    for name in sorted(set(base_units) & set(other_units)):
        base_status, base_counts, base_rc = base_units[name]
        other_status, other_counts, other_rc = other_units[name]
        if (base_status != other_status or base_counts != other_counts
                or base_rc != other_rc):
            problems.append(
                f"unit {name}: base {(base_status, base_counts, base_rc)} != "
                f"other {(other_status, other_counts, other_rc)}"
            )
    info = (
        f"summary total={base_summary.get('total')} "
        f"passed={base_summary.get('passed')} failed={base_summary.get('failed')} "
        f"units={len(base_units)}; "
        f"child_crash base={base_summary.get('child_crash')} "
        f"other={other_summary.get('child_crash')} "
        f"(informational); "
        f"child_timeout base={base_summary.get('child_timeout')} "
        f"other={other_summary.get('child_timeout')} (informational)"
    )
    # Problems first: main() shows only the first 200 chars of this detail,
    # so the unit tuples (with their return codes) must lead, not trail the
    # ~150-char info preamble.
    detail = info if not problems else "; ".join(problems[:5]) + " | " + info
    return not problems, detail


def oracle_counts(report_path):
    """{(fn, rv_hex): count} from teardown rv-traces, with stats."""
    oracle = {}
    tests_with_trace = 0
    excluded = 0
    with open(report_path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            if record.get("when") != "teardown":
                continue
            props = dict(record.get("user_properties") or [])
            trace = props.get("pkcs11_rv_trace")
            if trace is None:
                continue
            nodeid = str(record.get("nodeid", ""))
            if nodeid.endswith(MISATTRIBUTED_SUFFIX):
                excluded += 1
                continue
            tests_with_trace += 1
            for entry in trace:
                key = (entry["fn"], f"0x{entry['rv'] & 0xffffffffffffffff:016x}")
                oracle[key] = oracle.get(key, 0) + 1
    return oracle, tests_with_trace, excluded


def capture_counts(observed_path):
    """({(fn, rv_hex): count}, {fn: calls}, observed doc) from observed.json.

    Counts must already be exact nonnegative JSON integers; anything
    else raises a typed ValueError (harness error), never coerces.
    """
    observed = load_json(observed_path, "observed profile")
    capture = {}
    by_name = {}
    for function in observed.get("functions", []):
        names = function.get("names", [])
        calls = require_exact_count(
            function.get("calls", 0), f"function row {names!r} calls")
        rv_counts = function.get("rv_counts", {})
        for rv_hex, count in rv_counts.items():
            require_exact_count(
                count,
                f"function row {names!r} rv_counts[{rv_hex!r}]")
        for name in names:
            by_name[name] = by_name.get(name, 0) + calls
            for rv_hex, count in rv_counts.items():
                key = (name, rv_hex)
                capture[key] = capture.get(key, 0) + count
    return capture, by_name, observed


def row_rv_totals(functions):
    """{rv_hex: total count} over observed rows, each row counted once.

    Counts must already be exact nonnegative JSON integers; anything
    else raises a typed ValueError (harness error), never coerces.
    """
    totals = {}
    for function in functions or []:
        if not isinstance(function, dict):
            continue
        names = function.get("names", [])
        for rv_hex, count in (function.get("rv_counts") or {}).items():
            require_exact_count(
                count,
                f"function row {names!r} rv_counts[{rv_hex!r}]")
            totals[rv_hex] = totals.get(rv_hex, 0) + count
    return totals


def is_exact_count(value):
    """True for a genuine nonnegative JSON integer count (never bool)."""
    return (isinstance(value, int) and not isinstance(value, bool)
            and value >= 0)


def require_exact_count(value, where):
    """value if it is an exact count, else raise a typed ValueError.

    Extraction boundaries call this before any addition or conversion
    so malformed counts refuse loudly instead of coercing silently;
    both cell mains turn the ValueError into a harness error.
    """
    if not is_exact_count(value):
        raise ValueError(f"{where} is not an exact integer: {value!r}")
    return value


def overcount_check(capture, alias_totals):
    """[violation]: every captured count bounded by its alias total.

    For each captured function name, both the per-(function, rv)
    cells and the function total summed over every rv bucket must
    stay at or under the row alias total for that name: a return has
    one CKR_RV, so the breakdown can sit below `calls` when
    incomplete but never above it, in any single bucket or in total.
    Each violation is a typed dict with kind, function, rv (None for
    function-level findings), upper (None when absent or unusable)
    and got. A captured name with no alias entry, or a count that is
    not a nonnegative integer, fails closed with its own kind instead
    of defaulting or crashing.
    """
    violations = []
    cells = {}
    for key in sorted(capture):
        fn, rv_hex = key
        got = capture[key]
        if not is_exact_count(got):
            violations.append({
                "kind": "non-integer-count", "function": fn,
                "rv": rv_hex, "upper": None, "got": got,
            })
            continue
        cells.setdefault(fn, {})[rv_hex] = got
    for fn in sorted({key[0] for key in capture}):
        if fn not in alias_totals:
            total = sum(cells.get(fn, {}).values())
            violations.append({
                "kind": "missing-alias", "function": fn, "rv": None,
                "upper": None, "got": total,
            })
            continue
        upper = alias_totals[fn]
        if not is_exact_count(upper):
            violations.append({
                "kind": "non-integer-count", "function": fn,
                "rv": None, "upper": None, "got": upper,
            })
            continue
        for rv_hex in sorted(cells.get(fn, {})):
            got = cells[fn][rv_hex]
            if got > upper:
                violations.append({
                    "kind": "cell", "function": fn, "rv": rv_hex,
                    "upper": upper, "got": got,
                })
        total = sum(cells.get(fn, {}).values())
        if total > upper:
            violations.append({
                "kind": "function-total", "function": fn, "rv": None,
                "upper": upper, "got": total,
            })
    return violations


def format_overcount(violations, limit=5):
    """Detail fragments for the first violations, in order.

    Every kind renders explicitly; an unknown kind renders verbatim
    so a producer/consumer skew fails loud in the row detail instead
    of crashing the cell.
    """
    parts = []
    for item in violations[:limit]:
        kind = item.get("kind")
        fn = item.get("function")
        if kind == "cell":
            parts.append(
                f"{fn} {item['rv']}: alias total {item['upper']} "
                f"< captured {item['got']}")
        elif kind == "function-total":
            parts.append(
                f"{fn} (all rv): alias total {item['upper']} "
                f"< captured total {item['got']}")
        elif kind == "missing-alias":
            parts.append(
                f"{fn}: no alias total on record "
                f"(captured {item['got']})")
        elif kind == "non-integer-count":
            where = fn if item["rv"] is None else (
                f"{fn} {item['rv']}")
            parts.append(f"{where}: non-integer count {item['got']!r}")
        else:
            parts.append(f"unknown overcount violation {item!r}")
    return parts


def subset_check(oracle, capture, rv_totals):
    """(mismatches, call_recall, pair_recall, oracle_calls).

    capture attributes a shared row's rv_counts to every alias, so
    per-name coverage alone over-counts: an undercounted rv on one
    alias hides behind its twin. rv_totals (true per-rv row totals
    from row_rv_totals) bounds the claim both ways: covered calls cap
    at the true total per rv, and any rv whose oracle demand exceeds
    its row total is a budget mismatch.

    One-sided by itself (got >= want passes): callers also run
    overcount_check for the upper bound.
    """
    oracle_calls = sum(oracle.values())
    if oracle_calls == 0:
        return None, 0.0, 0.0, 0
    mismatches = []
    covered_by_rv = {}
    satisfied = 0
    for key, want in sorted(oracle.items()):
        got = capture.get(key, 0)
        covered_by_rv[key[1]] = covered_by_rv.get(key[1], 0) + min(got, want)
        if got >= want:
            satisfied += 1
        else:
            mismatches.append((key, want, got))
    want_by_rv = {}
    for (_name, rv_hex), want in oracle.items():
        want_by_rv[rv_hex] = want_by_rv.get(rv_hex, 0) + want
    for rv_hex in sorted(want_by_rv):
        got_total = rv_totals.get(rv_hex, 0)
        if want_by_rv[rv_hex] > got_total:
            mismatches.append((("*", rv_hex), want_by_rv[rv_hex], got_total))
    covered = sum(min(covered_by_rv.get(rv_hex, 0), rv_totals.get(rv_hex, 0))
                  for rv_hex in want_by_rv)
    call_recall = covered / oracle_calls
    pair_recall = satisfied / len(oracle) if oracle else 0.0
    return mismatches, call_recall, pair_recall, oracle_calls


# Required terminal verdict per (mode, leg): (completeness,
# verdict_detail, {gap class: required causes}, required skipped rows).
# Smoke is pinned from the pkcs11-check-smoke artifacts of
# privileged-tests runs 46940050181 (base bccb71bba) and 46895171391
# (85a4fb307), whose legs read identical shapes at both commits. Both
# legs read PARTIAL/concrete_gap with full recall: the
# discovery-unavailable skips predate the v0.7.2 window, so they are
# pinned, not excused.
#
# The pinned causes and skipped rows are REQUIRED, not exact. Run
# 47249033240 (base ff2c1a8e3) proved the exact-set pin wrong: with
# the shipped product unchanged since the green run, leg (b) honestly
# reported one extra `pause_partial` cause (full recall, no overcount;
# leg (c) still read the pinned set exactly) while the suite behaved
# identically on both sides of the flip (129 identical outcomes, 42
# oracle calls, 17 tests). The cause fires if and only if its typed
# counter is nonzero (render.rs `cause(o, "pause_partial",
# self.pause_partial > 0)`), so the product cannot report it
# dishonestly and the gate cannot pin its absence: a `--pause auto`
# stop unconfirmed in the bounded loop (local reproduction:
# attempts=6, confirmed=5, partial=1 with `confirmed + partial ==
# attempts`; release passes confirm 5/5) rides runner timing, not the
# suite. The gate therefore
# checks the terminal verdict against the product's own typed
# records: every reported cause must equal the recomputation from
# the counters (scripts/check-capture-evidence.py
# `expected_gap_classes`, the canonical cause<->counter mirror), and
# the pinned causes must be present (a silently healed PARTIAL still
# fails). A phantom (unbacked) cause and a dropped backed cause both
# fail; an extra honestly-backed cause passes.
#
# The skipped pin is a required multiset over a closed shape set: the
# pinned (name, reason) pairs must all be present, and every reported
# pair must reuse a pinned shape, but multiplicity floats with timing
# (identical suite behavior filed 2 rows in release and 4 in a slower
# debug observer: one row per dropped inventory pass, each a real
# per-event filing, not a coverage change). A new skip shape fails.
#
# Full mode has NO allowed calibration artifact (full cells run on
# schedule only; none of the synthesis-named runs 46940050181,
# 46895171391, 45702008127, 46115860733 carries one), so full-mode
# values are UNVERIFIED and stay out of the gate: full legs are
# shape-checked only. The single 64658b4cc sample is recorded in
# EXPECTED_TERMINAL_UNVERIFIED for a future calibration, never
# consulted by the gate.
REQUIRED_TERMINAL = {
    ("smoke", "b"): (
        "PARTIAL", "concrete_gap",
        {"observation": ["loader_discovery", "pid_descendant_gaps",
                         "skipped"],
         "attribution": ["semantic_unverified_slots"],
         "semantics": []},
        [("discovery subject", "discovery unavailable"),
         ("discovery subject", "discovery unavailable")],
    ),
    ("smoke", "c"): (
        "PARTIAL", "concrete_gap",
        {"observation": ["loader_discovery", "pid_descendant_gaps",
                         "skipped"],
         "attribution": ["discovery_uncorroborated"],
         "semantics": []},
        [("discovery subject", "discovery unavailable"),
         ("discovery subject", "discovery unavailable")],
    ),
}
# UNVERIFIED full-mode record (single pkcs11-check-full sample from
# schedule run 46743861676 at 64658b4cc; out-of-window source, kept
# for a future allowed calibration). The gate never reads this table.
EXPECTED_TERMINAL_UNVERIFIED = {
    ("full", "b"): (
        "PARTIAL", "concrete_gap",
        {"observation": ["discovery_truncated", "in_flight_at_end",
                         "loader_discovery", "pause_partial",
                         "pid_descendant_gaps", "skipped",
                         "unprotected_live_windows"],
         "attribution": ["semantic_unverified_slots"],
         "semantics": []},
        [("discovery subject", "discovery unavailable"),
         ("discovery subject", "prearm object unavailable"),
         ("learned provider file",
          "a provider file was learned after its first use; "
          "its earlier calls were not observed")],
    ),
    ("full", "c"): (
        "PARTIAL", "concrete_gap",
        {"observation": ["in_flight_at_end", "loader_discovery",
                         "pause_partial", "pid_descendant_gaps",
                         "skipped"],
         "attribution": ["discovery_uncorroborated"],
         "semantics": ["auth_state_ambiguities",
                       "semantic_capture_failures",
                       "state_reconciliations"]},
        [("discovery subject", "discovery unavailable"),
         ("discovery subject", "prearm object unavailable"),
         ("learned provider file",
          "a provider file was learned after its first use; "
          "its earlier calls were not observed")],
    ),
}
# Modes whose terminal values are UNVERIFIED (no allowed calibration
# artifact): shape-checked only, values never compared.
UNVERIFIED_MODES = frozenset({"full"})
COMPLETENESS_VALUES = frozenset({"COMPLETE", "PARTIAL"})
VERDICT_DETAIL_VALUES = frozenset({
    "clean_proven", "clean_but_unproven", "attribution_only",
    "concrete_gap",
})


def terminal_verdict_check(observed, mode, leg):
    """(ok, detail): the leg reads its required terminal verdict.

    Smoke legs pin completeness and verdict_detail exactly, require
    the pinned causes per class, require the reported terminal record
    (per-class causes and statuses plus open_calls and settlement) to
    equal the recomputation from the leg's own typed counters (via the
    canonical cause<->counter mirror
    `check-capture-evidence.expected_gap_classes`), and require the
    pinned skipped multiset over a closed shape set (multiplicity
    floats with timing; a new shape fails). Full-mode values are
    UNVERIFIED (see EXPECTED_TERMINAL_UNVERIFIED), so full legs are
    shape-checked only and never fail on values; the detail says
    UNVERIFIED. Malformed evidence refuses in every mode. A silently
    healed PARTIAL, a phantom (unbacked) cause, a dropped backed
    cause, an inconsistent status/open_calls/settlement, and a new
    skip shape each fail naming the field.
    """
    evidence = observed.get("evidence")
    if not isinstance(evidence, dict):
        return False, "evidence is not an object"
    got_complete = evidence.get("completeness")
    got_detail = evidence.get("verdict_detail")
    classes = evidence.get("gap_classes")
    if not isinstance(classes, dict):
        return False, "gap_classes is not an object"
    got_causes = {}
    got_statuses = {}
    for name in ("observation", "attribution", "semantics"):
        entry = classes.get(name)
        if not isinstance(entry, dict) or not isinstance(
                entry.get("causes"), list):
            return False, f"gap_classes.{name}.causes is not an array"
        causes = entry["causes"]
        if any(not isinstance(item, str) for item in causes):
            return False, (
                f"gap_classes.{name}.causes has a non-string cause")
        got_causes[name] = sorted(causes)
        if not isinstance(entry.get("status"), str):
            return False, f"gap_classes.{name}.status is not a string"
        got_statuses[name] = entry["status"]
    skipped = evidence.get("skipped")
    if not isinstance(skipped, list):
        return False, "skipped is not an array"
    pairs = []
    for row in skipped:
        if not isinstance(row, dict):
            return False, "skipped row is not an object"
        name = row.get("name")
        reason = row.get("reason")
        if not isinstance(name, str) or not isinstance(reason, str):
            return False, "skipped row lacks string name/reason"
        pairs.append((name, reason))
    if mode in UNVERIFIED_MODES:
        if got_complete not in COMPLETENESS_VALUES:
            return False, (
                f"completeness is not a verdict: {got_complete!r}")
        if got_detail not in VERDICT_DETAIL_VALUES:
            return False, (
                f"verdict_detail is not a detail: {got_detail!r}")
        return True, (
            f"terminal {got_complete}/{got_detail} UNVERIFIED "
            f"(shapes only, values not compared)")
    expected = REQUIRED_TERMINAL[(mode, leg)]
    want_complete, want_detail, want_causes, want_skipped = expected
    if got_complete != want_complete:
        return False, (
            f"completeness: want {want_complete!r}, "
            f"got {got_complete!r}")
    if got_detail != want_detail:
        return False, (
            f"verdict_detail: want {want_detail!r}, "
            f"got {got_detail!r}")
    for name in ("observation", "attribution", "semantics"):
        missing_required = sorted(set(want_causes[name]) - set(got_causes[name]))
        if missing_required:
            return False, (
                f"gap_classes.{name}.causes: missing required "
                f"{missing_required} (required {sorted(want_causes[name])}, "
                f"got {got_causes[name]})")
    if _EVIDENCE is None:
        return False, (
            "cause recompute unavailable: "
            f"{_EVIDENCE_LOAD_ERROR}")
    try:
        recomputed = _EVIDENCE.expected_gap_classes(evidence)
    except Exception as error:
        return False, f"cause recompute refused: {error}"
    for name in ("observation", "attribution", "semantics"):
        backed = sorted(recomputed[name]["causes"])
        if got_causes[name] != backed:
            extra = sorted(set(got_causes[name]) - set(backed))
            missing = sorted(set(backed) - set(got_causes[name]))
            return False, (
                f"gap_classes.{name}.causes disagree with the typed "
                f"counters: reported {got_causes[name]}, recomputed "
                f"{backed} (phantom {extra}, dropped {missing})")
    for name in ("observation", "attribution", "semantics"):
        want_status = recomputed[name]["status"]
        if got_statuses[name] != want_status:
            return False, (
                f"gap_classes.{name}.status disagrees with the typed "
                f"counters: reported {got_statuses[name]!r}, "
                f"recomputed {want_status!r}")
    for key in ("open_calls", "settlement"):
        if classes.get(key) != recomputed[key]:
            return False, (
                f"gap_classes.{key} disagrees with the typed counters: "
                f"reported {classes.get(key)!r}, "
                f"recomputed {recomputed[key]!r}")
    want_mult = Counter(want_skipped)
    got_mult = Counter(pairs)
    missing_rows = sorted((want_mult - got_mult).elements())
    if missing_rows:
        return False, (
            f"skipped rows: missing required {missing_rows} "
            f"(required {sorted(want_skipped)}, got {sorted(pairs)})")
    allowed_shapes = set(want_skipped)
    novel_shapes = sorted(set(pairs) - allowed_shapes)
    if novel_shapes:
        return False, (
            f"skipped rows: new shapes {novel_shapes} "
            f"(allowed {sorted(allowed_shapes)}, got {sorted(pairs)})")
    return True, (
        f"terminal {got_complete}/{got_detail} with required causes, "
        f"counter-backed causes and {len(pairs)} skipped rows")


def slot_exhaustion_evidence(observed):
    """True when the report names 512-slot refusal/retirement."""
    skipped = observed.get("modules_skipped", [])
    text = json.dumps(skipped)
    return (
        "512 attach slots" in text
        and ("retired" in text or "refusing" in text)
    )


def zero_probe_blindness(observed):
    """True when default discovery attached nothing on short-lived workers.

    Scan-only discovery without a manifest can miss every worker when they
    exit before the scan corroborates them: 0 probes, 0 functions, PARTIAL
    with named pid_descendant_gaps. The report is honest (gaps named, not
    silent zeros), but coverage is 0.
    """
    evidence = observed.get("evidence", {})
    return (
        evidence.get("attached_probes", -1) == 0
        and len(observed.get("functions", [])) == 0
        and int(evidence.get("pid_descendant_gaps", 0)) > 0
        and evidence.get("completeness") == "PARTIAL"
    )


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("smoke", "full"), required=True)
    parser.add_argument("--results-a", required=True)
    parser.add_argument("--report-a", required=True)
    parser.add_argument("--exit-a", required=True, type=int)
    parser.add_argument("--wall-a", required=True, type=float)
    parser.add_argument("--results-b", required=True)
    parser.add_argument("--report-b", required=True)
    parser.add_argument("--exit-b", required=True, type=int)
    parser.add_argument("--wall-b", required=True, type=float)
    parser.add_argument("--observed-b", required=True)
    parser.add_argument("--results-c", required=True)
    parser.add_argument("--report-c", required=True)
    parser.add_argument("--exit-c", required=True, type=int)
    parser.add_argument("--wall-c", required=True, type=float)
    parser.add_argument("--observed-c", required=True)
    parser.add_argument("--floor", required=True, type=float)
    parser.add_argument("--out-results", required=True)
    parser.add_argument("--out-summary", required=True)
    args = parser.parse_args(argv)

    try:
        # Identical results across a/b/c.
        ok_ab, detail_ab = compare_results(args.results_a, args.results_b, "a-vs-b")
        ok_ac, detail_ac = compare_results(args.results_a, args.results_c, "a-vs-c")
        outcomes_a = call_outcomes(args.report_a)
        outcomes_b = call_outcomes(args.report_b)
        outcomes_c = call_outcomes(args.report_c)
        only_ab, only_ba, diff_ab = compare_outcomes(outcomes_a, outcomes_b)
        only_ac, only_ca, diff_ac = compare_outcomes(outcomes_a, outcomes_c)
        outcomes_ok = not (only_ab or only_ba or diff_ab or only_ac or only_ca or diff_ac)
        identical_ok = ok_ab and ok_ac and outcomes_ok
        identical_detail = (
            f"results a-vs-b {'match' if ok_ab else 'DIFFER'}; "
            f"a-vs-c {'match' if ok_ac else 'DIFFER'}; "
            f"when=call outcomes n={len(outcomes_a)} "
            f"only_base_b={len(only_ab)} only_b={len(only_ba)} diff_b={len(diff_ab)} "
            f"only_base_c={len(only_ac)} only_c={len(only_ca)} diff_c={len(diff_ac)}"
        )
        if not ok_ab:
            identical_detail += f"; b: {detail_ab[:200]}"
        if not ok_ac:
            identical_detail += f"; c: {detail_ac[:200]}"
        print(f"identical-results: {'PASS' if identical_ok else 'FAIL'} {identical_detail}")

        # Observer clean: exits match base, observed.json valid v3.
        capture_c, by_name_c, observed_c = capture_counts(
            args.observed_c)
        capture_b, by_name_b, observed_b = capture_counts(
            args.observed_b)
        schema_b = observed_b.get("schema", "")
        schema_c = observed_c.get("schema", "")
        schema_ok = schema_b == "p11scope/observed-profile/v3" and schema_c == schema_b
        if args.mode == "smoke":
            exits_ok = args.exit_a == 0 and args.exit_b == 0 and args.exit_c == 0
            exits_detail = f"exits a/b/c={args.exit_a}/{args.exit_b}/{args.exit_c} (smoke wants 0/0/0)"
        else:
            exits_ok = args.exit_b == args.exit_a and args.exit_c == args.exit_a
            exits_detail = (
                f"exits a/b/c={args.exit_a}/{args.exit_b}/{args.exit_c} "
                f"(full wants b==a and c==a)"
            )
        observer_ok = exits_ok and schema_ok
        observer_detail = (
            f"{exits_detail}; observed schemas b/c={schema_b}/{schema_c} "
            f"(results.json present on all legs proves no SIGKILL abort)"
        )
        print(f"observer-clean: {'PASS' if observer_ok else 'FAIL'} {observer_detail}")

        # Leg (c) oracle subset, both directions, plus the pinned
        # terminal verdict.
        oracle_c, traced_c, excluded_c = oracle_counts(args.report_c)
        mismatches_c, recall_c, pair_c, total_c = subset_check(
            oracle_c, capture_c, row_rv_totals(observed_c.get("functions")))
        over_c = overcount_check(capture_c, by_name_c)
        verdict_c, verdict_detail_c = terminal_verdict_check(
            observed_c, args.mode, "c")
        if mismatches_c is None:
            manifest_ok = False
            manifest_detail = "oracle logged 0 calls (vacuous)"
        else:
            manifest_ok = (not mismatches_c and not over_c
                           and verdict_c)
            manifest_detail = (
                f"oracle {total_c} calls in {len(oracle_c)} (fn,rv) pairs "
                f"({traced_c} tests, {excluded_c} misattributed excluded); "
                f"call_recall={recall_c:.4f} pair_recall={pair_c:.4f}; "
                f"mismatches={len(mismatches_c)} "
                f"overcount={len(over_c)} verdict={verdict_c}"
            )
            for (fn, rv), want, got in mismatches_c[:5]:
                manifest_detail += f"; {fn} {rv}: want {want} got {got}"
            for part in format_overcount(over_c):
                manifest_detail += f"; {part}"
            if not verdict_c or args.mode in UNVERIFIED_MODES:
                manifest_detail += f"; terminal: {verdict_detail_c}"
        print(f"manifest-exact: {'PASS' if manifest_ok else 'FAIL'} {manifest_detail}")

        # Leg (b) default coverage vs floor, plus the upper bound
        # and the pinned terminal verdict on the passing path. The
        # named blind arms keep their own shape (no verdict pin);
        # full-mode verdicts are UNVERIFIED (shape-checked only).
        oracle_b, traced_b, excluded_b = oracle_counts(args.report_b)
        mismatches_b, recall_b, pair_b, total_b = subset_check(
            oracle_b, capture_b, row_rv_totals(observed_b.get("functions")))
        over_b = overcount_check(capture_b, by_name_b)
        verdict_b, verdict_detail_b = terminal_verdict_check(
            observed_b, args.mode, "b")
        if mismatches_b is None:
            coverage_ok = False
            coverage_expected = False
            coverage_detail = "oracle logged 0 calls (vacuous)"
        else:
            exhausted = slot_exhaustion_evidence(observed_b)
            zero_probe = zero_probe_blindness(observed_b)
            coverage_detail = (
                f"default call_recall={recall_b:.4f} pair_recall={pair_b:.4f} "
                f"oracle={total_b} calls ({traced_b} tests, {excluded_b} excluded) "
                f"floor={args.floor:.2f} slot_exhaustion={exhausted} "
                f"zero_probe={zero_probe} overcount={len(over_b)} "
                f"verdict={verdict_b}"
            )
            if recall_b >= args.floor:
                coverage_ok = (not over_b and verdict_b)
                coverage_expected = False
                for part in format_overcount(over_b):
                    coverage_detail += f"; {part}"
                if not verdict_b or args.mode in UNVERIFIED_MODES:
                    coverage_detail += (
                        f"; terminal: {verdict_detail_b}")
            elif recall_b < 0.05 and (exhausted or zero_probe):
                coverage_ok = False
                coverage_expected = True
                if exhausted:
                    reason = (
                        "512 slots retired then re-admission refused"
                    )
                else:
                    gaps = observed_b.get("evidence", {}).get("pid_descendant_gaps", 0)
                    reason = (
                        f"scan-only discovery attached 0 probes on short-lived "
                        f"workers (pid_descendant_gaps={gaps}, PARTIAL)"
                    )
                coverage_detail += (
                    f" (named expected-failure: default capture blind, {reason}; "
                    f"identical results + no abort still hold)"
                )
            else:
                coverage_ok = False
                coverage_expected = False
        print(
            f"default-coverage: {'PASS' if coverage_ok else 'EXPECTED-FAIL' if coverage_expected else 'FAIL'} "
            f"{coverage_detail}"
        )

        # Overhead (informational, never gated).
        overhead_b = args.wall_b - args.wall_a
        overhead_c = args.wall_c - args.wall_a
        print(
            f"wall: a={args.wall_a:.1f}s b={args.wall_b:.1f}s c={args.wall_c:.1f}s; "
            f"overhead b-a={overhead_b:+.1f}s c-a={overhead_c:+.1f}s"
        )

        rows = [
            {"cell": "pkcs11-check-identical-results", "pass": identical_ok,
             "qualification": "qualified", "detail": identical_detail[:500]},
            {"cell": "pkcs11-check-observer-clean", "pass": observer_ok,
             "qualification": "qualified", "detail": observer_detail[:500]},
            {"cell": "pkcs11-check-manifest-exact", "pass": manifest_ok,
             "qualification": "qualified", "detail": manifest_detail[:500]},
            {"cell": "pkcs11-check-default-coverage",
             "pass": coverage_ok,
             "qualification": "expected-failure" if coverage_expected else "qualified",
             "detail": coverage_detail[:500]},
        ]
        Path(args.out_results).write_text(
            "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8"
        )
        summary = (
            f"mode={args.mode} pinned pkcs11-check {PINNED_VERSION}\n"
            f"identical-results: {'PASS' if identical_ok else 'FAIL'}\n"
            f"observer-clean: {'PASS' if observer_ok else 'FAIL'}\n"
            f"manifest-exact: {'PASS' if manifest_ok else 'FAIL'}\n"
            f"default-coverage: {'PASS' if coverage_ok else 'EXPECTED-FAIL' if coverage_expected else 'FAIL'}\n"
            f"wall a/b/c={args.wall_a:.1f}/{args.wall_b:.1f}/{args.wall_c:.1f}s "
            f"overhead b-a={overhead_b:+.1f}s c-a={overhead_c:+.1f}s\n"
        )
        Path(args.out_summary).write_text(summary, encoding="utf-8")
        print(summary, end="")

        qualified_fail = (
            not identical_ok or not observer_ok or not manifest_ok
            or (not coverage_ok and not coverage_expected)
        )
        return 1 if qualified_fail else 0
    except SystemExit as error:
        return fail(str(error))
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        return fail(f"harness error: {error}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
