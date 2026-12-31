#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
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
  in-flight; a failed row always fails qualified (no blind arm).

It writes results.jsonl (five cells) and summary.txt, prints details, and
exits 0 when every qualified row passes, 1 when a qualified check fails,
2 on harness errors. PINs never appear in outputs.

On a qualified failure it also keeps failure-records.json next to
results.jsonl (the OUT dir is uploaded) and prints the same typed
records to stdout: every mismatch and overcount violation in full
(the one-line details truncate), the judged terminal verdict with
its want pin, and the full divergent node lists. A pass removes a
stale failure-records.json, so the file is present exactly when the
last run failed a qualified row.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import report_reasons

FAILURE_RECORDS_FILENAME = "failure-records.json"

PINNED_VERSION = "0.3.5"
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


def compare_result_parts(base_path, other_path, label):
    """(problems, info): the full typed identical-results judgment.

    compare_results renders the first problems into its one-line
    detail; the failure records keep the whole list.
    """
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
    total = base_summary.get("total")
    if not isinstance(total, int) or total <= 0:
        problems.append(f"no tests ran: base total {total!r}")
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
    return problems, info


def render_compare_detail(problems, info):
    """One-line detail: problems first, then the info preamble.

    main() shows only the first 200 chars of this detail, so the unit
    tuples (with their return codes) must lead, not trail the
    ~150-char info preamble.
    """
    return info if not problems else "; ".join(problems[:5]) + " | " + info


def compare_results(base_path, other_path, label):
    """Compare two results.json files; return (ok, detail)."""
    problems, info = compare_result_parts(base_path, other_path, label)
    return not problems, render_compare_detail(problems, info)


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


def mismatch_records(mismatches):
    """Typed [{function, rv, want, got}] for subset mismatches, in order."""
    return [{"function": fn, "rv": rv, "want": want, "got": got}
            for (fn, rv), want, got in mismatches]


# Expected terminal verdict per (mode, leg): (completeness,
# verdict_detail, {gap class: sorted causes}, skipped rows). Smoke is
# pinned from the pkcs11-check-smoke artifacts of privileged-tests
# runs 46940050181 (base bccb71bba) and 46895171391 (85a4fb307),
# whose legs read identical shapes at both commits. Both legs read
# PARTIAL/concrete_gap with full recall: the discovery-unavailable
# skips predate the v0.7.2 window, so they are pinned, not excused.
# The skipped multiset is pinned (stable across both samples).
# Every worker is stopped until its functions are hooked, so no program is
# named as unread (since 0.8.4).
# Full mode has NO allowed calibration artifact (full cells run on
# schedule only; none of the synthesis-named runs 46940050181,
# 46895171391, 45702008127, 46115860733 carries one), so full-mode
# values are UNVERIFIED and stay out of the gate: full legs are
# shape-checked only. The single 64658b4cc sample is recorded in
# EXPECTED_TERMINAL_UNVERIFIED for a future calibration, never
# consulted by the gate.
# Report sentences come from the generated file by canonical name.
DISCOVERY_UNAVAILABLE = report_reasons.text("DISCOVERY_UNAVAILABLE")
PREARM_OBJECT_UNAVAILABLE = report_reasons.text("PREARM_OBJECT_UNAVAILABLE")
EXPECTED_TERMINAL = {
    ("smoke", "b"): (
        "PARTIAL", "concrete_gap",
        {"observation": ["loader_discovery", "skipped"],
         "attribution": ["semantic_unverified_slots"],
         "semantics": []},
        [("discovery subject", DISCOVERY_UNAVAILABLE),
         ("discovery subject", DISCOVERY_UNAVAILABLE)],
    ),
    ("smoke", "c"): (
        "PARTIAL", "concrete_gap",
        {"observation": ["loader_discovery", "skipped"],
         "attribution": ["discovery_uncorroborated"],
         "semantics": []},
        [("discovery subject", DISCOVERY_UNAVAILABLE),
         ("discovery subject", DISCOVERY_UNAVAILABLE)],
    ),
}
# The getters of a provider count as proven when its table was read before they
# were hooked, which depends on the time the search in the file takes (since
# 0.8.3). So a leg without a manifest may also name nothing here.
GETTERS_UNPROVEN = ["semantic_unverified_slots"]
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
        [("discovery subject", DISCOVERY_UNAVAILABLE),
         ("discovery subject", PREARM_OBJECT_UNAVAILABLE),
         ("learned provider file",
          report_reasons.text("LEARNED_FIRST_RUN_REASON"))],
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
        [("discovery subject", DISCOVERY_UNAVAILABLE),
         ("discovery subject", PREARM_OBJECT_UNAVAILABLE),
         ("learned provider file",
          report_reasons.text("LEARNED_FIRST_RUN_REASON"))],
    ),
}
# Exit-rescan disclosure rows (0.7.3): the fix names a helper that
# exited during its memory re-scan instead of latching
# scan_unavailable. Exit timing varies run to run, so proven rows are
# allowed in any count (0..N); they are a disclosure, not a loss.
# The unproven twin stays red, consistent with the browser oracle.
EXIT_RESCAN_REASON = report_reasons.text("EXIT_RESCAN_PUBLIC_REASON")
EXIT_RESCAN_UNPROVEN_REASON = report_reasons.text("EXIT_RESCAN_UNPROVEN_PUBLIC_REASON")

# Reason decisions by canonical name (the class test reads these):
# every filed reason is either accepted or refused here.
# A reason in neither list fails the class test; add it where it
# belongs. Keep these literal: no comprehensions, no derivation.
CELL_COMPARE_ACCEPT_NAMES = (
    "DISCOVERY_UNAVAILABLE",
    "EXIT_RESCAN_PUBLIC_REASON",
)
CELL_COMPARE_REFUSE_NAMES = (
    "NULL_POINTER_REASON",
    "ENTRY_UNAVAILABLE",
    "TABLE_UNAVAILABLE",
    "SHARED_OVERLAY_UNCERTAINTY",
    "SAME_FILE_FOUND_LATE",
    "FILE_NOT_PROVEN",
    "FILE_OTHER_FILE",
    "FILE_THIRD_FILE",
    "FILE_FORGED",
    "FILE_OPEN_FOR_WRITING",
    "FILE_STILL_CHANGING",
    "PHYSICAL_IDENTITY_AMBIGUITY",
    "STATIC_GAP_INCOMPLETE",
    "STATIC_GAP_RECOVERED",
    "PROCESS_VIEW_CAPACITY_EXHAUSTED",
    "DEEP_SCAN_SELECTION_CAPPED",
    "LOADER_CONTEXT_CAPACITY_EXHAUSTED",
    "LOADER_CONTEXT_CHILD_RESERVE",
    "LOADER_SCAN_LEDGER_EXCEEDED",
    "LOADER_ARM_LEDGER_FULL",
    "DISCOVERY_WORK_CEILING_DEFERRED",
    "TICK_QUANTUM_DEFERRED",
    "ADMISSION_WINDOW_PENDING",
    "MANIFEST_OBJECT_UNAVAILABLE",
    "PREARM_OBJECT_UNAVAILABLE",
    "DISCOVERY_TRANSPORT_UNAVAILABLE",
    "MID_FLIGHT_REASON",
    "EXIT_RESCAN_UNPROVEN_PUBLIC_REASON",
    "SCAN_BUDGET_REASON",
    "LOADER_CONTEXT_REASON",
    "MAPPINGS_KEPT_CHANGING",
    "LOADER_HOOK_UNSET_REASON",
    "LOADER_ON_OVERLAY_REASON",
    "RUN_TREE_SURVIVORS",
    "RUN_TREE_DEGRADED",
    "RUN_TREE_MEMBERSHIP_UNKNOWN",
    "LEARNED_FIRST_RUN_REASON",
    "LEARNED_OVERFLOW_REASON",
    "LEARNED_CAP_REASON",
    "LEARNED_TABLE_CAP_REASON",
    "LEARNED_TABLE_UNBOUND_REASON",
    "LEARNED_TABLE_LATE_REASON",
    "LEARNED_TABLE_FILE_ONLY_REASON",
    "LEARNED_TABLE_SEARCH_ENDED_REASON",
    "LEARNED_TABLE_TOO_MANY_REASON",
    "LEARNED_TABLE_CUT_SHORT_REASON",
    "LEARNED_UNAVAILABLE_REASON",
    "LEARNED_REPLACED_DELETED_REASON",
    "LEARNED_UNNAMED_FILE_REASON",
    "LEARNED_DISABLED_REASON",
    "LEARNED_MOUNT_NAMESPACE_REASON",
    "LEARNED_UNMARKED_REASON",
    "LEARNED_UNJOINED_REASON",
    "LEARNED_NOTE_AMBIGUOUS_REASON",
    "LEARNED_NOTE_UNPINNED_REASON",
    "LEARNED_PROOF_PAST_RETENTION_REASON",
    "LEARNED_PROOF_SCATTERED_REASON",
    "LEARNED_PROOF_WITNESS_REASON",
    "LEARNED_PROOF_REFUSED_REASON",
    "LEARNED_PROOF_BUDGET_REASON",
    "COVERAGE_RETIRED_REASON",
    "REWRITTEN_FILE_REASON",
    "REWRITTEN_FILE_PAUSE_REASON",
    "REWRITTEN_FILE_LEFT_REASON",
    "UNREAD_FILE_REASON",
    "SECOND_COPY_REASON",
    "PAUSE_ARM_FAILED_REASON",
    "PAUSE_RELEASE_UNPROVEN_REASON",
    "PAUSE_STOP_DOUBT_SEEN_REASON",
    "PAUSE_STOP_DOUBT_UNREAD_REASON",
    "PAUSE_STOP_DOUBT_HOOKS_REASON",
    "PAUSE_STOP_DOUBT_REMOVAL_REASON",
    "PAUSE_STOP_DOUBT_KEY_REASON",
    "PAUSE_STOP_DOUBT_ARM_REASON",
    "MEMBER_STOP_UNAVAILABLE_REASON",
    "HANDOFF_REASON_STEP_PROFILE",
    "HANDOFF_REASON_STEP_TRACE",
    "HANDOFF_REASON_IDENTITY",
    "HANDOFF_REASON_TAIL_RETIRE",
    "HANDOFF_REASON_TAIL_CANCELLED",
    "HANDOFF_REASON_TAIL_DEADLINE",
    "HANDOFF_REASON_TAIL_DRAIN",
    "HANDOFF_REASON_EVENTS_DRAIN",
    "HANDOFF_REASON_EVENTS_OPEN",
    "HANDOFF_REASON_COUNTER",
    "HANDOFF_REASON_RING_LOSS",
    "HANDOFF_REASON_KERNEL",
    "STOPPED_BEFORE_ATTACH_REASON",
    "LAST_LOOK_ENDED_REASON",
    "LAST_LOOK_LOADED_REASON",
    "LAST_LOOK_UNCHECKED_REASON",
)
# Modes whose terminal values are UNVERIFIED (no allowed calibration
# artifact): shape-checked only, values never compared.
UNVERIFIED_MODES = frozenset({"full"})
COMPLETENESS_VALUES = frozenset({"COMPLETE", "PARTIAL"})
VERDICT_DETAIL_VALUES = frozenset({
    "clean_proven", "clean_but_unproven", "attribution_only",
    "concrete_gap",
})


def accepted_single_detail_transient(want_sem, got_sem, counter):
    """Whether the judged semantics term is the accepted transient.

    Exactly the field the v0.8.0 smoke flap tripped: pinned empty
    semantics causes, one observed ``semantic_capture_failures``
    cause, counter exactly one. The owning gate
    (:func:`terminal_verdict_check`) and the verdict-record printers
    share this predicate, so an accept can never print silently
    and the two can never skew.
    """
    return (want_sem == []
            and got_sem == ["semantic_capture_failures"]
            and counter == 1)


def derived_unprotected_window(records, coverage):
    """Whether ``unprotected_live_windows`` is the partial pause's twin.

    The producer derives that cause from the same event: it is set
    when a loader hit was not benign and the pause was not a full
    SIGSTOP, or when a manifest getter is active
    (``|| engine.getter_manifest_active()``; ``src/run/seal.rs``,
    ``unprotected_live_windows``). So a partial pause during a real
    load always carries it; the getter half alone is not accepted
    here, since a non-benign hit is still required below. Accepted
    only from typed records: the counter is positive (cause iff
    counter), the loader-discovery counters prove a non-benign hit,
    and the leg's coverage is exact -- call and pair recall 1.0 and
    no overcount (``coverage`` = (call_recall, pair_recall,
    overcount_rows); None refuses).
    """
    windows = records["unprotected_live_windows"]
    hits = records["loader_hits"]
    benign = records["loader_benign_hits"]
    if windows is None or hits is None or benign is None:
        return False
    if windows < 1 or hits <= benign:
        return False
    if coverage is None:
        return False
    call_recall, pair_recall, overcount_rows = coverage
    return (call_recall == 1.0 and pair_recall == 1.0
            and overcount_rows == 0)


def accepted_pause_partial(want_obs, got_obs, records, coverage=None):
    """Whether the judged observation term is the accepted pause drift.

    A partly confirmed pause is honest timing disclosure, not lost
    calls (recall is gated separately in the same row): the pinned
    observation causes plus exactly ``pause_partial``, proven by the
    typed pause lattice -- state ``partial``, at least one partial
    attempt, and counters that add up
    (attempts == confirmed + partial + unavailable). The gate and
    the printers share this predicate, like the transient's. The
    pause may also carry its derived twin ``unprotected_live_windows``
    (:func:`derived_unprotected_window`); any other extra cause fails.
    """
    if records["malformed"] is not None:
        return False
    partial = records["pause_partial"]
    if partial is None or partial < 1:
        return False
    if records["pause_unavailable"] != 0:
        # The pin carries no pause_unavailable cause, so any
        # unavailable attempt is a different shape than the
        # characterized drift (and its counter demands its cause).
        return False
    if records["pause"] != "partial":
        return False
    if records["pause_attempts"] != (
            records["pause_confirmed"] + partial
            + records["pause_unavailable"]):
        return False
    if got_obs == sorted(list(want_obs) + ["pause_partial"]):
        return True
    return (got_obs == sorted(list(want_obs)
                              + ["pause_partial", "unprotected_live_windows"])
            and derived_unprotected_window(records, coverage))


def judged_terminal_records(observed):
    """Typed terminal records the verdict judged, best-effort on malformed input.

    Returns {"completeness", "verdict_detail", "semantic_capture_failures",
    "gap_causes", "skipped", "malformed"}: the shapes
    terminal_verdict_check compares, with "malformed" naming the first
    malformed shape (None when the record is verdict-comparable) and
    the affected slice None. Never raises: a failure still keeps
    everything the gate saw.
    """
    records = {
        "completeness": None,
        "verdict_detail": None,
        "semantic_capture_failures": None,
        "pause": None,
        "pause_attempts": None,
        "pause_confirmed": None,
        "pause_partial": None,
        "pause_unavailable": None,
        "unprotected_live_windows": None,
        "loader_hits": None,
        "loader_benign_hits": None,
        "gap_causes": {"observation": None, "attribution": None,
                       "semantics": None},
        "skipped": None,
        "malformed": None,
    }
    evidence = observed.get("evidence")
    if not isinstance(evidence, dict):
        records["malformed"] = "evidence is not an object"
        return records
    records["completeness"] = evidence.get("completeness")
    records["verdict_detail"] = evidence.get("verdict_detail")
    counter = evidence.get("semantic_capture_failures")
    if (not isinstance(counter, int) or isinstance(counter, bool)
            or counter < 0):
        records["malformed"] = (
            "evidence.semantic_capture_failures is not a count")
        return records
    records["semantic_capture_failures"] = counter
    # The typed pause lattice: all five fields are required.
    # Shipped v3 evidence always carries them (the producer renders
    # the full live-evidence set; see LIVE_EVIDENCE_FIELDS in
    # render.rs), so absence is malformed, never a tolerated empty
    # record. A partial or mistyped pause record is malformed too,
    # never dropped.
    pause_fields = ("pause", "pause_attempts", "pause_confirmed",
                    "pause_partial", "pause_unavailable")
    present = [name for name in pause_fields if name in evidence]
    if len(present) != len(pause_fields):
        records["malformed"] = (
            "evidence pause fields are missing" if not present else
            "evidence pause fields are incomplete")
        return records
    if evidence["pause"] not in ("none", "sigstop", "partial"):
        records["malformed"] = "evidence.pause is not a pause state"
        return records
    for name in pause_fields[1:]:
        value = evidence[name]
        if (not isinstance(value, int) or isinstance(value, bool)
                or value < 0):
            records["malformed"] = f"evidence.{name} is not a count"
            return records
        records[name] = value
    records["pause"] = evidence["pause"]
    # The unprotected-window counter and the loader-discovery hit
    # counters: optional (older fixtures omit them, and then the
    # derived-window accept refuses), but a present field must be a
    # count.
    if "unprotected_live_windows" in evidence:
        value = evidence["unprotected_live_windows"]
        if (not isinstance(value, int) or isinstance(value, bool)
                or value < 0):
            records["malformed"] = (
                "evidence.unprotected_live_windows is not a count")
            return records
        records["unprotected_live_windows"] = value
    if "loader_discovery" in evidence:
        loader = evidence["loader_discovery"]
        if not isinstance(loader, dict):
            records["malformed"] = (
                "evidence.loader_discovery is not an object")
            return records
        for name, key in (("hits", "loader_hits"),
                          ("benign_hits", "loader_benign_hits")):
            value = loader.get(name)
            if (not isinstance(value, int) or isinstance(value, bool)
                    or value < 0):
                records["malformed"] = (
                    f"evidence.loader_discovery.{name} is not a count")
                return records
            records[key] = value
    classes = evidence.get("gap_classes")
    if not isinstance(classes, dict):
        records["malformed"] = "gap_classes is not an object"
        return records
    for name in ("observation", "attribution", "semantics"):
        entry = classes.get(name)
        if not isinstance(entry, dict) or not isinstance(
                entry.get("causes"), list):
            records["malformed"] = (
                f"gap_classes.{name}.causes is not an array")
            return records
        causes = entry["causes"]
        if any(not isinstance(item, str) for item in causes):
            records["malformed"] = (
                f"gap_classes.{name}.causes has a non-string cause")
            return records
        records["gap_causes"][name] = sorted(causes)
    skipped = evidence.get("skipped")
    if not isinstance(skipped, list):
        records["malformed"] = "skipped is not an array"
        return records
    pairs = []
    for row in skipped:
        if not isinstance(row, dict):
            records["malformed"] = "skipped row is not an object"
            return records
        name = row.get("name")
        reason = row.get("reason")
        if not isinstance(name, str) or not isinstance(reason, str):
            records["malformed"] = "skipped row lacks string name/reason"
            return records
        pairs.append({"name": name, "reason": reason})
    records["skipped"] = pairs
    return records


def terminal_want_records(mode, leg):
    """Pinned terminal want-records, or None when UNVERIFIED.

    Full-mode values are UNVERIFIED (see EXPECTED_TERMINAL_UNVERIFIED),
    so full legs carry no want pin: the gate never compares them.
    """
    if mode in UNVERIFIED_MODES:
        return None
    want_complete, want_detail, want_causes, want_skipped = (
        EXPECTED_TERMINAL[(mode, leg)])
    return {
        "completeness": want_complete,
        "verdict_detail": want_detail,
        "semantic_capture_failures": 0,
        "gap_causes": {
            name: sorted(want_causes[name])
            for name in ("observation", "attribution", "semantics")
        },
        "skipped": [{"name": name, "reason": reason}
                    for name, reason in sorted(want_skipped)],
    }


def terminal_records(observed, mode, leg, ok, detail):
    """Typed {"ok", "detail", "want", "got"} for a judged terminal verdict."""
    return {
        "ok": ok,
        "detail": detail,
        "want": terminal_want_records(mode, leg),
        "got": judged_terminal_records(observed),
    }


def terminal_verdict_check(observed, mode, leg, coverage=None):
    """(ok, detail): the leg reads its pinned terminal verdict exactly.

    Smoke legs compare completeness, verdict_detail, per-class cause
    sets and the skipped multiset by exact equality, except proven
    exit-rescan rows, which are allowed in any count. Full-mode
    values are UNVERIFIED (see EXPECTED_TERMINAL_UNVERIFIED), so
    full legs are shape-checked only and never fail on values; the
    detail says UNVERIFIED. Malformed evidence refuses in every
    mode. A drift in either direction (a new loss row or a silently
    healed PARTIAL) fails naming the field, as does an unproven
    exit-rescan row. A leg pinned to unproven getters may name none
    (:data:`GETTERS_UNPROVEN`). Two characterized exceptions: the transient
    (pinned empty semantics causes with a zero count, or the single
    semantic_capture_failures cause with a count of one -- a transient
    single-detail loss with recall intact; every other semantics
    combination fails) and the partly confirmed pause (pinned
    observation causes plus pause_partial, proven by the typed pause
    lattice, optionally with its derived unprotected_live_windows
    twin when ``coverage`` -- (call_recall, pair_recall,
    overcount_rows) -- is exact; every other observation combination
    fails).

    The judged shapes come from judged_terminal_records, the same
    extraction the failure records keep, so the gate and the kept
    records cannot skew.
    """
    records = judged_terminal_records(observed)
    if records["malformed"] is not None:
        return False, records["malformed"]
    got_complete = records["completeness"]
    got_detail = records["verdict_detail"]
    got_causes = records["gap_causes"]
    pairs = [(row["name"], row["reason"]) for row in records["skipped"]]
    # The pause lattice and its cause implications are shape, not
    # value: they judge in every mode, before the full-mode
    # UNVERIFIED return, because full legs compare no values but
    # still refuse internally contradictory evidence. The lattice
    # is the producer's derivation (none iff no attempts, sigstop
    # iff attempts>0 with no partial/unavailable, partial
    # otherwise; counters add up), and each pause cause is present
    # iff its counter is positive (render.rs emits both pairs).
    if records["pause"] is not None:
        attempts = records["pause_attempts"]
        partial = records["pause_partial"]
        unavailable = records["pause_unavailable"]
        lattice = ("none" if attempts == 0 else
                   "sigstop" if partial == 0 and unavailable == 0
                   else "partial")
        if records["pause"] != lattice or attempts != (
                records["pause_confirmed"] + partial + unavailable):
            return False, (
                f"evidence pause counters do not form the "
                f"{records['pause']!r} lattice (attempts={attempts} "
                f"confirmed={records['pause_confirmed']} "
                f"partial={partial} unavailable={unavailable})")
        obs_causes = got_causes["observation"]
        for cause, counter in (("pause_partial", partial),
                               ("pause_unavailable", unavailable)):
            if (cause in obs_causes) == (counter > 0):
                continue
            if cause in obs_causes:
                return False, (
                    f"gap_classes.observation.causes names {cause} "
                    f"but evidence.{cause} is {counter} "
                    f"(cause iff counter)")
            return False, (
                f"evidence.{cause} is {counter} without the {cause} "
                f"cause (cause iff counter)")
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
    unproven = [pair for pair in pairs
                if pair[1] == EXIT_RESCAN_UNPROVEN_REASON]
    if unproven:
        return False, (
            f"unproven exit-rescan row present: {unproven}")
    pairs = [pair for pair in pairs
             if pair[1] != EXIT_RESCAN_REASON]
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
    want = sorted(want_causes["attribution"])
    getters_proven = want == GETTERS_UNPROVEN and got_causes["attribution"] == []
    if got_causes["attribution"] != want and not getters_proven:
        return False, (
            f"gap_classes.attribution.causes: want {want}, "
            f"got {got_causes['attribution']}")
    # The observation term judges the real invariant, not absolute
    # absence of the pause disclosure. A partly confirmed pause
    # (pause_partial) varies run to run on identical binaries under
    # host load while every call stays observed; the gate accepts
    # exactly the pinned causes plus that one cause, proven by the
    # typed pause lattice (:func:`accepted_pause_partial`). Recall
    # is gated separately in the same row, so the accept never
    # excuses a missed call. (Cause-iff-counter for both pause
    # counters was already judged above, in every mode.)
    want_obs = sorted(want_causes["observation"])
    got_obs = got_causes["observation"]
    pause_accepted = False
    if got_obs == want_obs:
        pass
    elif accepted_pause_partial(want_obs, got_obs, records, coverage):
        pause_accepted = True
    else:
        return False, (
            f"gap_classes.observation.causes: want {want_obs}, "
            f"got {got_obs}")
    # The semantics term judges the real invariant, not absolute
    # absence. Measured on identical binaries: a transient
    # single-detail loss recurs with recall exact, every table
    # identical and the counter exactly one, while the positive
    # increment path behind it is not yet identified; the accept
    # is provisional pending that mechanism. The gate accepts
    # exactly that shape -- pinned empty causes with a zero count,
    # or the single cause with a count of one -- and refuses every
    # other combination, including a count with no cause and a
    # cause with any other count (the producer names the cause
    # iff the counter is positive).
    want_sem = sorted(want_causes["semantics"])
    got_sem = got_causes["semantics"]
    counter = records["semantic_capture_failures"]
    if got_sem == want_sem and counter == 0:
        transient = False
    elif accepted_single_detail_transient(want_sem, got_sem, counter):
        transient = True
    elif got_sem != want_sem:
        return False, (
            f"gap_classes.semantics.causes: want {want_sem}, "
            f"got {got_sem}")
    else:
        return False, (
            f"evidence.semantic_capture_failures is {counter} with "
            f"pinned causes {want_sem} (cause iff counter)")
    if sorted(pairs) != sorted(want_skipped):
        return False, (
            f"skipped rows: want {sorted(want_skipped)}, "
            f"got {sorted(pairs)}")
    accepts = []
    if transient:
        accepts.append(
            "accepted single-detail transient "
            "(semantic_capture_failures counter==1)")
    if pause_accepted:
        accepts.append(
            f"accepted pause_partial (pause=partial "
            f"attempts={records['pause_attempts']} "
            f"confirmed={records['pause_confirmed']} "
            f"partial={records['pause_partial']} "
            f"unavailable={records['pause_unavailable']})")
        if "unprotected_live_windows" in got_obs:
            accepts.append(
                f"accepted derived unprotected_live_windows "
                f"(loader hits={records['loader_hits']} "
                f"benign={records['loader_benign_hits']}, coverage exact)")
    if accepts:
        return True, (
            f"terminal {got_complete}/{got_detail} with pinned causes "
            f"and {len(pairs)} skipped rows except "
            + "; ".join(accepts))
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
    """({fn: calls}, {fn: in_flight}, {(fn, rv): count}, [ambiguous]).

    The maps hold exact per-function evidence from single-name,
    non-aliased provider rows only (same-name retirement duplicates
    sum disjoint windows). rv keys normalize to int (hex on the
    wire). Every shape is validated first: a missing or mistyped
    functions array, row, names array, rv_counts object or count —
    and an empty names array, which the schema never allows — raises
    a typed ValueError (harness error), never coerces and never
    attributes a string name character by character.

    Rows outside the exactly-comparable shape never enter the maps:
    a row with
    len(names) != 1 or a truthy aliased flag is alias-shaped, and
    when any of its three count shapes is nonzero (calls, in_flight,
    or a nonempty rv_counts — a present-but-zero rv key still
    counts) it lands in ambiguous, because aliased slots are never
    split into guessed per-name counts. Zero-count alias rows are
    ignored only after that three-shape check. Each ambiguous record
    names the row: {"names", "calls", "in_flight", "rv_keys"}.
    """
    functions = observed.get("functions")
    if not isinstance(functions, list):
        raise ValueError("observed functions is not an array")
    calls_map = {}
    flying = {}
    per_rv = {}
    ambiguous = []
    for row in functions:
        if not isinstance(row, dict):
            raise ValueError(f"function row is not an object: {row!r}")
        names = row.get("names")
        if (not isinstance(names, list)
                or any(not isinstance(name, str) for name in names)):
            raise ValueError(
                f"function row {names!r} names is not a string array")
        if not names:
            raise ValueError("function row names is empty (schema-invalid)")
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
        for rv_hex, count in rv_counts.items():
            normalize_rv_key(rv_hex, f"observed function {names!r}")
            require_exact_count(
                count,
                f"function row {names!r} rv_counts[{rv_hex!r}]")
        if len(names) != 1 or row.get("aliased"):
            if calls != 0 or in_flight != 0 or len(rv_counts) != 0:
                ambiguous.append({
                    "names": list(names), "calls": calls,
                    "in_flight": in_flight,
                    "rv_keys": len(rv_counts),
                })
            continue
        name = names[0]
        calls_map[name] = calls_map.get(name, 0) + calls
        flying[name] = flying.get(name, 0) + in_flight
        for rv_hex, count in rv_counts.items():
            rv = normalize_rv_key(rv_hex, f"observed function {name!r}")
            key = (name, rv)
            per_rv[key] = per_rv.get(key, 0) + count
    return calls_map, flying, per_rv, ambiguous


def counter_equality_check(results_path, observed_path):
    """(ok, detail): one-run per-function counter equality for a leg.

    pkcs11-check's call_counters (results.json) against p11scope's
    functions[] (observed.json) from the SAME run: per function,
    pkcs11 calls == p11scope calls + in_flight (entered-but-crashed
    calls reconcile as in-flight, as the 0.3.5rc1 run did); per
    (function, rv), exact. Absent counters or a zero total fail as
    vacuous; malformed counts raise ValueError (harness error). A row
    with counted aliased evidence fails closed with the typed
    aliased-counter-ambiguous qualified failure: exact per-function
    equality is unknowable there, and aliased slots are never split
    into guessed per-name counts.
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
    by_name, flying, s_rv, ambiguous = observed_counter_maps(observed)
    if ambiguous:
        names = sum(len(record["names"]) for record in ambiguous)
        detail = (
            f"aliased-counter-ambiguous: {len(ambiguous)} row(s) with "
            f"counted evidence under {names} names (exact per-function "
            "equality unknowable)"
        )
        for record in ambiguous[:5]:
            detail += (
                f"; names={record['names']}: "
                f"calls={record['calls']} "
                f"in_flight={record['in_flight']} "
                f"rv_keys={record['rv_keys']}"
            )
        return False, detail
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


def oracle_row_records(row, mode, floor=None):
    """Typed failure records for one judged oracle row (subset + upper bound)."""
    records = {
        "oracle_calls": row["total"],
        "oracle_pairs": len(row["oracle"]),
        "traced_tests": row["traced"],
        "excluded": row["excluded"],
        "call_recall": row["recall"],
        "pair_recall": row["pair_recall"],
        "vacuous": row["mismatches"] is None,
        "mismatches": mismatch_records(row["mismatches"] or []),
        "overcount": row["overcount"],
        "terminal": terminal_records(
            row["observed"], mode, row["leg"],
            row["verdict_ok"], row["verdict_detail"]),
    }
    if floor is not None:
        records["floor"] = floor
        records["slot_exhaustion"] = row["slot_exhaustion"]
        records["zero_probe"] = row["zero_probe"]
    return records


def write_failure_records(records_path, mode, floor, identical, observer,
                          manifest, coverage, counter_equality=None):
    """Keep and print the typed records behind a qualified failure.

    Passing rows record null; the named expected-failure coverage arm
    is an accepted outcome and records null too. The printed text and
    the kept file are one serialization, so they cannot skew.
    """
    failed_rows = []
    records = {
        "mode": mode,
        "failed_rows": failed_rows,
        "identical_results": None,
        "observer_clean": None,
        "manifest_exact": None,
        "default_coverage": None,
        "counter_equality": None,
    }
    if not identical["ok"]:
        failed_rows.append("pkcs11-check-identical-results")
        legs = {}
        for key, label, base_path, other_path in identical["legs"]:
            problems, info = compare_result_parts(
                base_path, other_path, label)
            legs[key] = {"ok": not problems, "problems": problems,
                         "info": info}
        records["identical_results"] = {
            "a_vs_b": legs["a_vs_b"],
            "a_vs_c": legs["a_vs_c"],
            "outcomes": identical["outcomes"],
        }
    if not observer["ok"]:
        failed_rows.append("pkcs11-check-observer-clean")
        records["observer_clean"] = {
            "exits": observer["exits"],
            "exits_ok": observer["exits_ok"],
            "schemas": observer["schemas"],
            "schema_ok": observer["schema_ok"],
        }
    if not manifest["ok"]:
        failed_rows.append("pkcs11-check-manifest-exact")
        records["manifest_exact"] = oracle_row_records(manifest, mode)
    if not coverage["ok"] and not coverage["expected"]:
        failed_rows.append("pkcs11-check-default-coverage")
        records["default_coverage"] = oracle_row_records(
            coverage, mode, floor)
    if counter_equality is not None and not counter_equality["ok"]:
        failed_rows.append("pkcs11-check-counter-equality")
        records["counter_equality"] = {
            "ok": False,
            "detail": counter_equality["detail"],
        }
    text = json.dumps(records, indent=2, sort_keys=True) + "\n"
    Path(records_path).write_text(text, encoding="utf-8")
    print(f"failure-records: {records_path}")
    print(text, end="")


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
    records_path = Path(args.out_results).parent / FAILURE_RECORDS_FILENAME

    try:
        # A stale failure record from a previous run into a reused OUT
        # must not be mistaken for this run's judgment.
        records_path.unlink(missing_ok=True)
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
        coverage_c = (None if mismatches_c is None
                      else (recall_c, pair_c, len(over_c)))
        verdict_c, verdict_detail_c = terminal_verdict_check(
            observed_c, args.mode, "c", coverage_c)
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
            records_c = judged_terminal_records(observed_c)
            transient_c = (
                verdict_c
                and args.mode not in UNVERIFIED_MODES
                and records_c["malformed"] is None
                and accepted_single_detail_transient(
                    sorted(EXPECTED_TERMINAL[(args.mode, "c")][2]["semantics"]),
                    records_c["gap_causes"]["semantics"],
                    records_c["semantic_capture_failures"]))
            pause_c = (
                verdict_c
                and args.mode not in UNVERIFIED_MODES
                and accepted_pause_partial(
                    sorted(EXPECTED_TERMINAL[(args.mode, "c")][2]["observation"]),
                    records_c["gap_causes"]["observation"],
                    records_c, coverage_c))
            if (not verdict_c or transient_c or pause_c
                    or args.mode in UNVERIFIED_MODES):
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
        coverage_b = (None if mismatches_b is None
                      else (recall_b, pair_b, len(over_b)))
        verdict_b, verdict_detail_b = terminal_verdict_check(
            observed_b, args.mode, "b", coverage_b)
        exhausted = slot_exhaustion_evidence(observed_b)
        zero_probe = zero_probe_blindness(observed_b)
        if mismatches_b is None:
            coverage_ok = False
            coverage_expected = False
            coverage_detail = "oracle logged 0 calls (vacuous)"
            blind_b = False
        else:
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
                records_b = judged_terminal_records(observed_b)
                transient_b = (
                    verdict_b
                    and args.mode not in UNVERIFIED_MODES
                    and records_b["malformed"] is None
                    and accepted_single_detail_transient(
                        sorted(EXPECTED_TERMINAL[(args.mode, "b")][2]["semantics"]),
                        records_b["gap_causes"]["semantics"],
                        records_b["semantic_capture_failures"]))
                pause_b = (
                    verdict_b
                    and args.mode not in UNVERIFIED_MODES
                    and accepted_pause_partial(
                        sorted(EXPECTED_TERMINAL[(args.mode, "b")][2]["observation"]),
                        records_b["gap_causes"]["observation"],
                        records_b, coverage_b))
                if (not verdict_b or transient_b or pause_b
                        or args.mode in UNVERIFIED_MODES):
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

        # Leg (b) one-run counter equality. F4 (controller tier-1):
        # no blind arm — a failed equality row always fails qualified
        # and exits nonzero, blind or not.
        eq_ok, eq_detail = counter_equality_check(
            args.results_b, args.observed_b)
        print(
            f"counter-equality: {'PASS' if eq_ok else 'FAIL'} "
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
             "qualification": "qualified",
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
            f"counter-equality: {'PASS' if eq_ok else 'FAIL'}\n"
            f"wall a/b/c={args.wall_a:.1f}/{args.wall_b:.1f}/{args.wall_c:.1f}s "
            f"overhead b-a={overhead_b:+.1f}s c-a={overhead_c:+.1f}s\n"
        )
        Path(args.out_summary).write_text(summary, encoding="utf-8")
        print(summary, end="")

        qualified_fail = (
            not identical_ok or not observer_ok or not manifest_ok
            or (not coverage_ok and not coverage_expected)
            or not eq_ok
        )
        if qualified_fail:
            write_failure_records(
                records_path,
                mode=args.mode, floor=args.floor,
                identical={
                    "ok": identical_ok,
                    "legs": [("a_vs_b", "a-vs-b",
                              args.results_a, args.results_b),
                             ("a_vs_c", "a-vs-c",
                              args.results_a, args.results_c)],
                    "outcomes": {
                        "tests": len(outcomes_a),
                        "only_base_b": only_ab, "only_b": only_ba,
                        "diff_b": diff_ab,
                        "only_base_c": only_ac, "only_c": only_ca,
                        "diff_c": diff_ac,
                    },
                },
                observer={
                    "ok": observer_ok,
                    "exits_ok": exits_ok, "schema_ok": schema_ok,
                    "exits": {"a": args.exit_a, "b": args.exit_b,
                              "c": args.exit_c},
                    "schemas": {"b": schema_b, "c": schema_c},
                },
                manifest={
                    "ok": manifest_ok, "leg": "c",
                    "oracle": oracle_c, "mismatches": mismatches_c,
                    "recall": recall_c, "pair_recall": pair_c,
                    "total": total_c, "traced": traced_c,
                    "excluded": excluded_c, "overcount": over_c,
                    "verdict_ok": verdict_c,
                    "verdict_detail": verdict_detail_c,
                    "observed": observed_c,
                },
                coverage={
                    "ok": coverage_ok,
                    "expected": coverage_expected, "leg": "b",
                    "oracle": oracle_b, "mismatches": mismatches_b,
                    "recall": recall_b, "pair_recall": pair_b,
                    "total": total_b, "traced": traced_b,
                    "excluded": excluded_b, "overcount": over_b,
                    "verdict_ok": verdict_b,
                    "verdict_detail": verdict_detail_b,
                    "observed": observed_b,
                    "slot_exhaustion": exhausted,
                    "zero_probe": zero_probe,
                },
                counter_equality={"ok": eq_ok, "detail": eq_detail})
        return 1 if qualified_fail else 0
    except SystemExit as error:
        return fail(str(error))
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        return fail(f"harness error: {error}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
