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
  named expected-failure when slot exhaustion blinds the default capture;
- leg (b) one-run counter equality: pkcs11-check's call_counters vs
  p11scope's functions from the same run, per function and per
  (function, rv), with entered-but-crashed calls reconciled as
  in-flight (or the same named expected-failure when blind).

It writes results.jsonl (five cells) and summary.txt, prints details, and
exits 0 when every qualified row passes, 1 when a qualified check fails,
2 on harness errors. PINs never appear in outputs.
"""

import argparse
import json
import sys
from pathlib import Path

PINNED_VERSION = "0.3.2"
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


# Expected terminal verdict per (mode, leg): (completeness,
# verdict_detail, {gap class: sorted causes}, skipped rows). Smoke is
# pinned from the pkcs11-check-smoke artifacts of privileged-tests
# runs 46940050181 (base bccb71bba) and 46895171391 (85a4fb307),
# whose legs read identical shapes at both commits. Both legs read
# PARTIAL/concrete_gap with full recall: the discovery-unavailable
# skips predate the v0.7.2 window, so they are pinned, not excused.
# The skipped multiset is pinned (stable across both samples).
# Full mode has NO allowed calibration artifact (full cells run on
# schedule only; none of the synthesis-named runs 46940050181,
# 46895171391, 45702008127, 46115860733 carries one), so full-mode
# values are UNVERIFIED and stay out of the gate: full legs are
# shape-checked only. The single 64658b4cc sample is recorded in
# EXPECTED_TERMINAL_UNVERIFIED for a future calibration, never
# consulted by the gate.
EXPECTED_TERMINAL = {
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
    """(ok, detail): the leg reads its pinned terminal verdict exactly.

    Smoke legs compare completeness, verdict_detail, per-class cause
    sets and the skipped multiset by exact equality. Full-mode values
    are UNVERIFIED (see EXPECTED_TERMINAL_UNVERIFIED), so full legs
    are shape-checked only and never fail on values; the detail says
    UNVERIFIED. Malformed evidence refuses in every mode. A drift in
    either direction (a new loss row or a silently healed PARTIAL)
    fails naming the field.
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
    expected = EXPECTED_TERMINAL[(mode, leg)]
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
        want = sorted(want_causes[name])
        if got_causes[name] != want:
            return False, (
                f"gap_classes.{name}.causes: want {want}, "
                f"got {got_causes[name]}")
    if sorted(pairs) != sorted(want_skipped):
        return False, (
            f"skipped rows: want {sorted(want_skipped)}, "
            f"got {sorted(pairs)}")
    return True, (
        f"terminal {got_complete}/{got_detail} with pinned causes "
        f"and {len(pairs)} skipped rows")


def normalize_rv_key(key, where):
    """CK_RV as an int from a decimal or 0x-prefixed JSON key.

    pkcs11-check emits decimal strings ("0"); observed.json emits hex
    ("0x0000000000000000"). Anything else raises a typed ValueError
    (harness error), never coerces.
    """
    if not isinstance(key, str):
        raise ValueError(f"{where} rv key is not a string: {key!r}")
    lowered = key.lower()
    if lowered.startswith("0x"):
        digits = lowered[2:]
        if not digits or any(
                char not in "0123456789abcdef" for char in digits):
            raise ValueError(f"{where} rv key is not hex: {key!r}")
        return int(digits, 16)
    if not key.isdigit():
        raise ValueError(f"{where} rv key is not decimal: {key!r}")
    return int(key, 10)


def pkcs11_counter_maps(counters):
    """({fn: calls}, {(fn, rv): count}, total) over modules and buckets.

    Every module (including the "" unknown module) and every bucket
    counts: per-function totals are whole-run entries. Bucket-level
    "calls" is ignored (the producer owns that subtotal); by_rv may
    be absent or null (an all-crashed function records no return).
    Counts must already be exact nonnegative JSON integers; anything
    else raises a typed ValueError (harness error), never coerces.
    """
    if not isinstance(counters, dict):
        raise ValueError(f"call_counters is not an object: {counters!r}")
    by_module = counters.get("by_module")
    if not isinstance(by_module, dict):
        raise ValueError("call_counters.by_module is not an object")
    modules = by_module.get("by_module")
    if not isinstance(modules, dict):
        raise ValueError(
            "call_counters.by_module.by_module is not an object")
    per_fn = {}
    per_rv = {}
    for module, block in modules.items():
        where = f"module {module!r}"
        if not isinstance(block, dict):
            raise ValueError(f"{where} block is not an object")
        buckets = block.get("buckets")
        if not isinstance(buckets, dict):
            raise ValueError(f"{where} buckets is not an object")
        for bucket, bucket_block in buckets.items():
            bucket_where = f"{where} bucket {bucket!r}"
            if not isinstance(bucket_block, dict):
                raise ValueError(f"{bucket_where} is not an object")
            by_fn = bucket_block.get("by_fn")
            if not isinstance(by_fn, dict):
                raise ValueError(f"{bucket_where} by_fn is not an object")
            for fn, entry in by_fn.items():
                entry_where = f"{bucket_where} function {fn!r}"
                if not isinstance(entry, dict):
                    raise ValueError(
                        f"{entry_where} is not an object")
                calls = require_exact_count(
                    entry.get("calls"), f"{entry_where} calls")
                per_fn[fn] = per_fn.get(fn, 0) + calls
                by_rv = entry.get("by_rv", {})
                if by_rv is None:
                    by_rv = {}
                if not isinstance(by_rv, dict):
                    raise ValueError(
                        f"{entry_where} by_rv is not an object")
                for rv_key, record in by_rv.items():
                    rv = normalize_rv_key(rv_key, entry_where)
                    if not isinstance(record, dict):
                        raise ValueError(
                            f"{entry_where} by_rv[{rv_key!r}] "
                            "is not an object")
                    count = require_exact_count(
                        record.get("count"),
                        f"{entry_where} by_rv[{rv_key!r}].count")
                    key = (fn, rv)
                    per_rv[key] = per_rv.get(key, 0) + count
    return per_fn, per_rv, sum(per_fn.values())


def observed_counter_maps(observed):
    """({fn: calls}, {fn: in_flight}, {(fn, rv): count}) from functions[].

    A row attributes to every name in "names", exactly like
    capture_counts/by_name. rv keys normalize to int (hex on the
    wire). Every shape is validated: a missing or mistyped functions
    array, row, names array, rv_counts object or count raises a typed
    ValueError (harness error), never coerces and never attributes a
    string name character by character.
    """
    functions = observed.get("functions")
    if not isinstance(functions, list):
        raise ValueError("observed functions is not an array")
    calls_map = {}
    flying = {}
    per_rv = {}
    for row in functions:
        if not isinstance(row, dict):
            raise ValueError(f"function row is not an object: {row!r}")
        names = row.get("names")
        if (not isinstance(names, list)
                or any(not isinstance(name, str) for name in names)):
            raise ValueError(
                f"function row {names!r} names is not a string array")
        calls = require_exact_count(
            row.get("calls", 0), f"function row {names!r} calls")
        in_flight = require_exact_count(
            row.get("in_flight", 0), f"function row {names!r} in_flight")
        rv_counts = row.get("rv_counts", {})
        if rv_counts is None:
            rv_counts = {}
        if not isinstance(rv_counts, dict):
            raise ValueError(
                f"function row {names!r} rv_counts is not an object")
        for name in names:
            calls_map[name] = calls_map.get(name, 0) + calls
            flying[name] = flying.get(name, 0) + in_flight
            for rv_hex, count in rv_counts.items():
                rv = normalize_rv_key(
                    rv_hex, f"observed function {name!r}")
                require_exact_count(
                    count,
                    f"function row {names!r} rv_counts[{rv_hex!r}]")
                key = (name, rv)
                per_rv[key] = per_rv.get(key, 0) + count
    return calls_map, flying, per_rv


def counter_equality_check(results_path, observed_path):
    """(ok, detail): one-run per-function counter equality for a leg.

    pkcs11-check's call_counters (results.json) against p11scope's
    functions[] (observed.json) from the SAME run: per function,
    pkcs11 calls == p11scope calls + in_flight (entered-but-crashed
    calls reconcile as in-flight, as the 0.3.5rc1 run did); per
    (function, rv), exact. Absent counters or a zero total fail as
    vacuous; malformed counts raise ValueError (harness error).
    """
    results = load_json(results_path, "pkcs11-check results")
    if not isinstance(results, dict):
        raise ValueError(f"{results_path} results is not an object")
    counters = results.get("call_counters")
    if counters is None:
        return False, f"no call_counters in {results_path} (vacuous)"
    p_fn, p_rv, p_total = pkcs11_counter_maps(counters)
    if p_total == 0:
        return False, (
            f"pkcs11-check counted 0 calls in {results_path} (vacuous)")
    observed = load_json(observed_path, "observed profile")
    if not isinstance(observed, dict):
        raise ValueError(f"{observed_path} observed is not an object")
    by_name, flying, s_rv = observed_counter_maps(observed)
    s_calls = sum(by_name.values())
    s_flying = sum(flying.values())
    fn_diffs = []
    for fn in sorted(set(p_fn) | set(by_name) | set(flying)):
        want = p_fn.get(fn, 0)
        got_calls = by_name.get(fn, 0)
        got_fly = flying.get(fn, 0)
        if want != got_calls + got_fly:
            fn_diffs.append((fn, want, got_calls, got_fly))
    rv_diffs = []
    for key in sorted(set(p_rv) | set(s_rv)):
        want = p_rv.get(key, 0)
        got = s_rv.get(key, 0)
        if want != got:
            rv_diffs.append((key, want, got))
    ok = not fn_diffs and not rv_diffs
    detail = (
        f"pkcs11 {p_total} calls in {len(p_fn)} functions; "
        f"p11scope {s_calls} calls + {s_flying} in-flight in "
        f"{len(set(by_name) | set(flying))} functions; "
        f"fn_diffs={len(fn_diffs)} rv_diffs={len(rv_diffs)}"
    )
    for fn, want, got_calls, got_fly in fn_diffs[:5]:
        detail += f"; {fn}: pkcs11 {want} p11scope {got_calls}+{got_fly}"
    for (fn, rv), want, got in rv_diffs[:5]:
        detail += f"; {fn} rv={rv:#x}: pkcs11 {want} p11scope {got}"
    return ok, detail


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
            blind_b = False
        else:
            exhausted = slot_exhaustion_evidence(observed_b)
            zero_probe = zero_probe_blindness(observed_b)
            blind_b = recall_b < 0.05 and (exhausted or zero_probe)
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
            elif blind_b:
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

        # Leg (b) one-run counter equality, with the same named
        # blind arm as default-coverage (a blind default leg
        # observes nothing, so its counters cannot match).
        eq_ok, eq_detail = counter_equality_check(
            args.results_b, args.observed_b)
        eq_expected = not eq_ok and blind_b
        print(
            f"counter-equality: {'PASS' if eq_ok else 'EXPECTED-FAIL' if eq_expected else 'FAIL'} "
            f"{eq_detail}"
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
            {"cell": "pkcs11-check-counter-equality",
             "pass": eq_ok,
             "qualification": "expected-failure" if eq_expected else "qualified",
             "detail": eq_detail[:500]},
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
            f"counter-equality: {'PASS' if eq_ok else 'EXPECTED-FAIL' if eq_expected else 'FAIL'}\n"
            f"wall a/b/c={args.wall_a:.1f}/{args.wall_b:.1f}/{args.wall_c:.1f}s "
            f"overhead b-a={overhead_b:+.1f}s c-a={overhead_c:+.1f}s\n"
        )
        Path(args.out_summary).write_text(summary, encoding="utf-8")
        print(summary, end="")

        qualified_fail = (
            not identical_ok or not observer_ok or not manifest_ok
            or (not coverage_ok and not coverage_expected)
            or (not eq_ok and not eq_expected)
        )
        return 1 if qualified_fail else 0
    except SystemExit as error:
        return fail(str(error))
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        return fail(f"harness error: {error}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
