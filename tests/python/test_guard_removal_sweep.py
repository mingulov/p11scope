#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mechanical guard-removal sweep over the canary/G4/G5 oracle guards.

Parses scripts/check-capture-evidence.py with ast, derives the swept
function scope MECHANICALLY as the call-graph closure from the lane
entry points (validate_canary, validate_induced) plus the functions
called by unconditional module-level statements (import-time
derivation) and the fixture-oracle family by naming convention, then
collects EVERY guard statement (assert, require/uint/guard-helper
bare calls, raise) in that scope — including other lanes' branches
of validate_induced. Each collected guard is removed in turn in a
temp copy (replaced by `pass`, so the mutant is exactly "this guard
is gone") and run against the committed canary suite: the checker
self-test plus the checker-touching test classes at both widths
(CANARY_TEST_CLASSES below, completeness-pinned behaviorally by
test_guard_sweep_corpus.py: every swept guard must be reached by the
corpus or pinned in the reachability registry). There is no
hand-named function list and no silent
exemption: a validator the entries can reach is collected, whatever
its name.

Verdict per collected guard, computed by the run itself (no
hand-written reasons: a KILLED verdict exists only when this run
recorded the kill, and every other guard is a SURVIVOR emitted as a
typed JSON record):
- KILLED: some suite leg failed on removal.
- SURVIVOR: removal passes the suite (verdict-identical on the
  committed corpus, re-verified every run).
- ERROR: the mutant leg timed out or the harness broke (fail closed).

The committed baseline (guard_sweep_baseline.json) records the last
verified full-run verdict per guard. The nightly gate fails only
when a guard that was KILLED in the baseline survives, when the
survivor set grows (a surviving guard the baseline never recorded),
or on any ERROR/timeout — plus the lane-owned invariant: a
lane-domain survivor fails naming it (this lane owns their
diagnostic precision). A baseline survivor that is now killed, or a
guard that is gone, is good news and passes with an informational
line. Subset runs (--guard/--suite) print records without verdicts.

Self-checks (loop rule: mechanical, no judgement): the run set must
equal the collected set; call edges include higher-order references
(a bare module-function Name in value position, e.g. map(f, ...),
counts as an edge); any dynamic dispatch the edges cannot resolve
(getattr/eval/exec/__import__/globals/locals/vars) fails closed
naming it.

Usage:
  python3 -I tests/python/test_guard_removal_sweep.py [-v] [--workers N]
  python3 -I tests/python/test_guard_removal_sweep.py --list
  python3 -I tests/python/test_guard_removal_sweep.py --guard INDEX [--suite ...]
  python3 -I tests/python/test_guard_removal_sweep.py --write-baseline [--workers N]

Bare or -v runs the unittest wrapper below (the sweep as one typed
test); explicit sweep flags keep the direct CLI. --write-baseline
regenerates the committed baseline from a full run (refusing on any
ERROR or lane-owned survivor); CI never writes.
"""

import argparse
import ast
import concurrent.futures
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "check-capture-evidence.py"
FIXTURE = ROOT / "crates" / "discover" / "tests" / "fixture" / "version_matrix.c"
TESTFILE = ROOT / "tests" / "python" / "test_canary_evidence.py"

# Lane entry points whose call-graph closure is swept. Nested helpers
# defined inside swept functions are descended into, and bare calls to
# those nested names count as guards.
ENTRY_POINTS = ("validate_canary", "validate_induced")

# Fixture-drift oracle family (self-test-time oracles over fixed inputs,
# killed by committed drift rows): swept as roots by naming convention,
# since the entries never call them. The convention is load-bearing.
ORACLE_PREFIXES = ("matrix_fixture_", "fixture_bytes_")

# Lane-domain naming convention: closure members under these names get
# per-guard removal checks (this lane owns their diagnostic precision);
# every other closure member gets a whole-function weakening check
# instead (behavioral coverage without owning another lane's staging).
# Nothing is unverified either way: a survivor in either tier fails.
LANE_PREFIXES = (
    "validate_canary",
    "validate_induced",
    "validate_object_canary_",
    "exact_canary_",
    "exact_matrix_",
    "exact_scan_",
    "exact_shape",
    "exact_table_",
    "version_canary_",
    "matrix_fixture_",
    "fixture_bytes_",
    "apply_fixture_",
    "first_byte_difference",
    "surface_signature",
    "table_signature",
    "matrix_shape",
    "expected_scan_agreement",
    "derive_matrix_",
)

# The matrix-oracle seam: validate_induced lane branches reaching it are
# this lane's (canary/G4/G5 validate the version-matrix provider through
# it); branches that never reach it are other gates.
MATRIX_SEAM = "exact_matrix_observation"

# Bare Name-calls that are validation stages, besides nested helpers
# (take, anchored, pinned_line). matrix_fixture_path is deliberately
# absent: it returns a value and is never a guard.
CALL_NAMES = {
    "require",
    "uint",
    "matrix_fixture_bytes_match_live",
    "matrix_fixture_transcription_matches_source",
    "fixture_bytes_comparison_has_no_normaliser",
}
CALL_PREFIXES = ("exact_", "validate_")

CANARY_TEST_CLASSES = (
    "MatrixBuildFlagsTests",
    "VersionCanaryPrefixTests",
    "OwnedMetricsOracleTests",
    "PinOmissionNotesCanaryTests",
    "DiscoveryModeCanaryTests",
)

# TestCase classes in test_canary_evidence.py that never touch the
# capture checker (subject/dumper bytes only), each with its reason.
# The corpus gate (test_guard_sweep_corpus.py) fails closed on any
# discovered class in neither this list nor CANARY_TEST_CLASSES, so a
# new checker-touching class cannot land unlisted again.
NOT_CHECKER_CLASSES = {
    "ImportSafetyTests": "subject .so import/CLI safety via subprocess only",
    "TargetWidthPathTests": "subject --self-test target-width plumbing only",
    "OwnedMapWrapperTests": "owned-map wrapper reads via subject/dumper only",
    "TaskStorageInventoryTests": "task-storage inventory via subject/dumper only",
    "TaskStorageReaderTests": "task-storage reader bytes via subject/dumper only",
    "StoppedPopulationTests": "stopped-owner accounting via subject/dumper only",
    "FinalScannerSurfaceTests": "final-scanner surface bytes via subject only",
    "StartRingSurfaceIntegrationTests": "start-ring surface bytes via subject only",
    "HostileStartTests": "hostile start-record bytes via subject only",
    "FaultStartTests": "fault start-record bytes via subject only",
    "RingLayoutTests": "ring layout bytes via subject only",
    "EventLayoutTests": "event layout bytes via subject only",
    "RawSafeEventTests": "raw safe-event bytes via subject only",
    "RawDiagnosticEventTests": "raw diagnostic-event bytes via subject only",
}

SUITE_TIMEOUT = 600


class SweepError(Exception):
    """The sweep itself is broken (not a survivor)."""


def guard_call_name(node, nested_defs):
    """The guard name if this Expr is a bare guard call, else None."""
    if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
        return None
    func = node.value.func
    if not isinstance(func, ast.Name):
        return None
    name = func.id
    if name in CALL_NAMES or name in nested_defs:
        return name
    if name.startswith(CALL_PREFIXES):
        return name
    return None


def is_guard_stmt(node, nested_defs):
    return (
        isinstance(node, (ast.Assert, ast.Raise))
        or guard_call_name(node, nested_defs) is not None
    )


def nested_def_names(func_node):
    names = set()
    for node in ast.walk(func_node):
        if node is not func_node and isinstance(node, ast.FunctionDef):
            names.add(node.name)
    return names


# Names that must always be bare statements (never valid in an
# expression). exact_/validate_ and nested helpers are exempt: some also
# return values (skips = exact_canary_discovery_skips(...)), and only
# their bare calls are guards. Their validation effect is covered by the
# guards inside their own bodies, which are swept when in scope.
ALWAYS_BARE = {
    "require",
    "uint",
    "matrix_fixture_bytes_match_live",
    "matrix_fixture_transcription_matches_source",
    "fixture_bytes_comparison_has_no_normaliser",
}


def forbid_guard_calls_in_expressions(func_node):
    """An always-bare guard call inside an expression would be silently
    missed, so fail loudly instead."""
    parents = {}
    for node in ast.walk(func_node):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    for node in ast.walk(func_node):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in ALWAYS_BARE:
                parent = parents.get(node)
                if not (isinstance(parent, ast.Expr) and parent.value is node):
                    raise SweepError(
                        f"{func_node.name}:{node.lineno}: guard call "
                        f"{node.func.id} is not a bare statement"
                    )


def collect_guards(func_node):
    """All guard statements in a scope function: (lineno, end, kind,
    item) where item is the dotted nested qualname from the parser
    (outer.inner for a guard in a nested def, else the outer name).
    If statements are descended into, never enumerated: removing the
    leaf guard (replaced by `pass`) is exactly "this guard is gone"."""
    nested_defs = nested_def_names(func_node)
    forbid_guard_calls_in_expressions(func_node)
    guards = []

    def visit(stmts, path):
        for stmt in stmts:
            if is_guard_stmt(stmt, nested_defs):
                kind = (
                    "assert" if isinstance(stmt, ast.Assert)
                    else "raise" if isinstance(stmt, ast.Raise)
                    else "call:" + guard_call_name(stmt, nested_defs)
                )
                guards.append((stmt.lineno, stmt.end_lineno, kind,
                               ".".join(path)))
            elif isinstance(stmt, ast.FunctionDef):
                visit(stmt.body, path + [stmt.name])
            elif isinstance(stmt, ast.If):
                visit(stmt.body, path)
                visit(stmt.orelse, path)
            elif isinstance(stmt, (ast.For, ast.While)):
                visit(stmt.body, path)
                visit(stmt.orelse, path)
            elif isinstance(stmt, ast.With):
                visit(stmt.body, path)
            elif isinstance(stmt, ast.Try):
                visit(stmt.body, path)
                visit(stmt.orelse, path)
                visit(stmt.finalbody, path)
                for handler in stmt.handlers:
                    visit(handler.body, path)
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    visit(case.body, path)

    visit(func_node.body, [func_node.name])
    # No other statement may share the guard's lines (single-line
    # compounds like `for x in y: require(z)` would corrupt the mutant).
    spans = [
        (n.lineno, n.end_lineno) for n in ast.walk(func_node)
        if isinstance(n, ast.stmt)
    ]
    for lineno, end, kind, _ in guards:
        for start, stop in spans:
            if stop < lineno or start > end:
                continue
            if start <= lineno and stop >= end:
                continue  # ancestor block: fine
            raise SweepError(
                f"{func_node.name}:{lineno}: guard {kind} shares lines with "
                f"another statement ({start}-{stop})"
            )
    return guards


def referenced_names(func_node, funcs):
    """Module-level function names referenced anywhere inside func_node:
    direct calls plus higher-order references in value position (map(f,
    ...), callbacks, aliases). Conservative: a bare Name may denote a
    call edge the direct-call walk would miss."""
    names = set()
    for node in ast.walk(func_node):
        if (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                and node.id in funcs):
            names.add(node.id)
    return names


# Dynamic dispatch the static edges cannot resolve: fail closed.
DYNAMIC_DISPATCH = (
    "getattr",
    "eval",
    "exec",
    "__import__",
    "globals",
    "locals",
    "vars",
)


def fail_closed_dynamic(funcs, scope):
    """Any dynamic dispatch inside the swept scope fails naming it."""
    for name in sorted(scope):
        for node in ast.walk(funcs[name]):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in DYNAMIC_DISPATCH:
                    raise SweepError(
                        f"{name}:{node.lineno}: dynamic dispatch "
                        f"{node.func.id}() cannot be edged statically"
                    )


def module_level_roots(tree, funcs):
    """Functions called by unconditional module-level statements: the
    import-time derivation whose outputs the validators consume. Calls
    under `if`/`try`/etc. (like main()) are not derivation."""
    roots = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign,
                              ast.AugAssign, ast.Assert)):
            for node in ast.walk(stmt):
                if (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name)
                        and node.func.id in funcs):
                    roots.add(node.func.id)
    return roots


def closure_scope(tree, funcs):
    """Roots and their transitive closure over reference edges (direct
    calls plus higher-order Name references). Roots: the lane entries,
    functions called by unconditional module-level statements
    (import-time derivation), and the fixture-oracle family by naming
    convention. No statement filtering: G-branch callees enter like
    everything else (their guards route to other-gate dispositions).
    Returns (roots, scope)."""
    for name in ENTRY_POINTS:
        if name not in funcs:
            raise SweepError(f"entry point {name} is gone")
    family = {n for n in funcs if n.startswith(ORACLE_PREFIXES)}
    if not family:
        raise SweepError("fixture-oracle family is empty")
    roots = set(ENTRY_POINTS) | module_level_roots(tree, funcs) | family
    seen, stack = set(roots), []
    for name in roots:
        stack.extend(referenced_names(funcs[name], funcs) - seen)
    for stmt in tree.body:
        if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign,
                              ast.AugAssign, ast.Assert)):
            for sub in ast.walk(stmt):
                if (isinstance(sub, ast.Name)
                        and isinstance(sub.ctx, ast.Load)
                        and sub.id in funcs
                        and sub.id not in seen):
                    stack.append(sub.id)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        stack.extend(referenced_names(funcs[name], funcs) - seen)
    return roots, seen


def lane_owned(name):
    """Lane-domain naming convention (see LANE_PREFIXES): routing rule
    for acceptance (per-guard kills required), never for enumeration."""
    return name.startswith(LANE_PREFIXES)


def induced_branch_spans(func_node, funcs):
    """Line spans of validate_induced lane branches that never reach the
    matrix seam, for routing their guards to other-gate dispositions
    (the guards are still collected and run like everything else).
    Returns (other-gate spans, branch labels). Fails closed when the
    lane dispatch is absent or nothing reaches the seam."""
    def reaches_seam(stmts):
        seen, stack = set(), []
        for sub in ast.walk(ast.Module(body=stmts, type_ignores=[])):
            if (isinstance(sub, ast.Name)
                    and isinstance(sub.ctx, ast.Load)
                    and sub.id in funcs):
                stack.append(sub.id)
        while stack:
            callee = stack.pop()
            if callee in seen:
                continue
            seen.add(callee)
            if callee == MATRIX_SEAM:
                return True
            stack.extend(referenced_names(funcs[callee], funcs) - seen)
        return False

    def is_lane_test(test):
        return (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and test.left.id == "lane"
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq)
            and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant)
        )

    dropped, labels = [], []
    for stmt in func_node.body:
        if not isinstance(stmt, ast.If) or not is_lane_test(stmt.test):
            continue
        node = stmt
        while True:
            lane = node.test.comparators[0].value
            reaches = reaches_seam(node.body)
            labels.append((lane, reaches))
            if not reaches:
                dropped.append(
                    (node.body[0].lineno, node.body[-1].end_lineno))
            if (len(node.orelse) == 1
                    and isinstance(node.orelse[0], ast.If)
                    and is_lane_test(node.orelse[0].test)):
                node = node.orelse[0]
            else:
                break
        if node.orelse:
            reaches = reaches_seam(node.orelse)
            labels.append(("else", reaches))
            if not reaches:
                dropped.append(
                    (node.orelse[0].lineno, node.orelse[-1].end_lineno))
    return dropped, labels


CHECKER_REL = "scripts/check-capture-evidence.py"


def read_source_text(path):
    """File text with byte-faithful line endings (no universal-
    newline translation), so hashed spans are the file's bytes."""
    return path.read_bytes().decode("utf-8")


def guard_span_id(source_name, func, kind, span_bytes):
    """Content hash of a guard's EXACT span bytes plus its file and
    item path: no whitespace collapse, no normalisation, no
    newline translation. func is the dotted nested qualname from
    the parser (outer.inner), so any byte change inside the span
    or any move between items makes a NEW guard with no inherited
    verdict; edits elsewhere (even ones shifting line numbers)
    keep every guard's identity, since it never depends on
    position. Byte-identical twins in one item still share a hash
    and disambiguate by source-order occurrence: inserting a new
    identical twin shifts later occurrences, which fails the gate
    loudly on the shifted guard until regen. Same-item
    branch movement (between same-indent sibling branches) is
    likewise occurrence-keyed, not hashed: standing escalation,
    owner decision pending on whether identity ends here or
    also hashes the enclosing control-flow headers."""
    digest = hashlib.sha1()
    for part in (source_name, "\x00", func, "\x00", kind, "\x00"):
        digest.update(part.encode("utf-8"))
    digest.update(span_bytes)
    return digest.hexdigest()[:12]


def enumerate_guards(source, source_name=CHECKER_REL):
    """Every guard in the closure scope, with routing and stable IDs.

    Returns (guards, info) where each guard is
    (func, lineno, end, kind, routing, guard_id); func is the
    dotted nested qualname from the parser (outer.inner for a
    guard in a nested def, else the outer name). info carries the
    scope, roots, branch labels and other-gate spans. Routing is
    other-gate (inside a non-matrix lane branch), lane-owned (lane
    convention on the outer name), or platform. Fails closed on
    dynamic dispatch and on a vanished lane dispatch or seam.
    source_name is the logical file identity salted into every
    guard hash (synthetic sources pass their own name; staged
    checker copies keep CHECKER_REL)."""
    tree = ast.parse(source)
    source_lines = source.splitlines(keepends=True)
    funcs = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            funcs[node.name] = node
    roots, scope = closure_scope(tree, funcs)
    fail_closed_dynamic(funcs, scope)
    spans, labels = induced_branch_spans(funcs["validate_induced"], funcs)
    if not labels:
        raise SweepError("validate_induced has no lane dispatch to route")
    if not any(reaches for _, reaches in labels):
        raise SweepError("no induced lane branch reaches the matrix seam")
    guards = []
    for name in [n for n in funcs if n in scope]:
        for lineno, end, kind, item in collect_guards(funcs[name]):
            if name == "validate_induced" and any(
                    start <= lineno and end <= stop
                    for start, stop in spans):
                routing = "other-gate"
            elif lane_owned(name):
                routing = "lane-owned"
            else:
                routing = "platform"
            guards.append([item, lineno, end, kind, routing, None])
    # Order by the outer scope function (the qualname's first
    # dotted component; def names cannot contain dots), then line.
    order = list(funcs)
    guards.sort(key=lambda g: (order.index(g[0].split(".", 1)[0]),
                               g[1]))
    seen = {}
    for guard in guards:
        func, lineno, end, kind = guard[0], guard[1], guard[2], guard[3]
        span_bytes = "".join(source_lines[lineno - 1: end]).encode("utf-8")
        span = guard_span_id(source_name, func, kind, span_bytes)
        key = (func, kind, span)
        occurrence = seen.get(key, 0)
        seen[key] = occurrence + 1
        guard[5] = f"{func}:{kind}:{span}:{occurrence}"
    ids = [guard[5] for guard in guards]
    if len(set(ids)) != len(ids):
        raise SweepError("duplicate guard IDs enumerated")
    info = {"labels": labels, "scope": scope, "roots": roots,
            "other_gate_spans": spans}
    return [tuple(guard) for guard in guards], info


BASELINE_FILE = "tests/python/guard_sweep_baseline.json"

BASELINE_STATUSES = ("KILLED", "SURVIVOR")


def _no_duplicate_object(pairs):
    """Strict JSON object: any repeated key fails closed."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise SweepError(f"duplicate baseline key: {key}")
        obj[key] = value
    return obj


def _is_int(value):
    """True only for a real int (a bool is never a count)."""
    return type(value) is int


def load_baseline():
    """Committed verdict baseline: ({guard_id: record}, generated).

    Fails closed (SweepError) when the file is missing, unreadable,
    not strict JSON (duplicate keys refused at every level), has
    unknown fields or wrong types, or its counts do not reconcile
    with its records."""
    path = ROOT / BASELINE_FILE
    if not path.is_file():
        raise SweepError(f"baseline file is missing: {BASELINE_FILE}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise SweepError(
            f"baseline file is unreadable: {error}") from error
    try:
        payload = json.loads(text,
                             object_pairs_hook=_no_duplicate_object)
    except SweepError:
        raise
    except ValueError as error:
        raise SweepError(
            f"baseline file is not valid JSON: {error}") from error
    if not isinstance(payload, dict) or set(payload) != {
            "generated", "guards"}:
        raise SweepError(
            "baseline file is not a {generated, guards} object")
    generated = payload["generated"]
    guards = payload["guards"]
    if not isinstance(generated, dict) or set(generated) != {
            "from_sha", "utc", "guards", "counts"}:
        raise SweepError("baseline generated block is malformed")
    if not isinstance(guards, dict):
        raise SweepError("baseline guards block is malformed")
    counts = generated["counts"]
    if (not isinstance(counts, dict)
            or set(counts) != {"killed", "survivors"}
            or not isinstance(generated["from_sha"], str)
            or not isinstance(generated["utc"], str)
            or not _is_int(generated["guards"])
            or not _is_int(counts["killed"])
            or not _is_int(counts["survivors"])):
        raise SweepError("baseline generated block is malformed")
    for gid, record in guards.items():
        parts = gid.split(":")
        if (not isinstance(record, dict)
                or set(record) != {"status", "routing", "func",
                                   "lineno", "fingerprint"}
                or record["status"] not in BASELINE_STATUSES
                or not isinstance(record["routing"], str)
                or not isinstance(record["func"], str)
                or not _is_int(record["lineno"])
                or not isinstance(record["fingerprint"], str)
                or len(parts) < 4
                or not parts[-1].isdigit()
                or record["fingerprint"] != parts[-2]):
            raise SweepError(f"malformed baseline record: {gid}")
    killed = sum(1 for r in guards.values() if r["status"] == "KILLED")
    survivors = sum(
        1 for r in guards.values() if r["status"] == "SURVIVOR")
    counts = generated.get("counts", {})
    if (generated.get("guards") != len(guards)
            or counts.get("killed") != killed
            or counts.get("survivors") != survivors):
        raise SweepError("baseline counts do not reconcile")
    return guards, generated


def baseline_from_results(results):
    """Baseline payload for a full run's results (refusing ERRORs,
    lane-owned survivors, and unknown statuses)."""
    guards = {}
    for guard, status, _ in results:
        func, lineno, _, _, routing, gid = guard
        if status == "ERROR":
            raise SweepError(
                f"refusing to baseline an ERROR record: {gid}")
        if status == "SURVIVED" and routing == "lane-owned":
            raise SweepError(
                f"refusing to baseline a lane-owned survivor: {gid}")
        if status not in ("KILLED", "SURVIVED"):
            raise SweepError(
                f"refusing to baseline an unknown status: {gid}")
        guards[gid] = {
            "status": "KILLED" if status == "KILLED" else "SURVIVOR",
            "routing": routing,
            "func": func,
            "lineno": lineno,
            "fingerprint": gid.split(":")[-2],
        }
    try:
        sha = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=60,
            check=True,
        ).stdout.strip()
    except (subprocess.SubprocessError, OSError) as error:
        raise SweepError(
            f"cannot record the baseline SHA: {error}") from error
    killed = sum(1 for r in guards.values() if r["status"] == "KILLED")
    return {
        "generated": {
            "from_sha": sha,
            "utc": datetime.datetime.now(
                datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "guards": len(guards),
            "counts": {"killed": killed,
                       "survivors": len(guards) - killed},
        },
        "guards": guards,
    }


def guard_record(guard, status, detail):
    """The typed per-guard record this run emits."""
    func, lineno, _, kind, routing, gid = guard
    return {"gid": gid, "func": func, "lineno": lineno, "kind": kind,
            "routing": routing, "status": status, "detail": detail}


def remove_guard(source_lines, guard):
    """Replace the guard's line range with `pass` at its indent."""
    _, lineno, end, _, _, _ = guard
    indent = source_lines[lineno - 1][
        : len(source_lines[lineno - 1]) - len(source_lines[lineno - 1].lstrip())
    ]
    return source_lines[: lineno - 1] + [f"{indent}pass\n"] + source_lines[end:]


def run(cmd, cwd, env, timeout):
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            cwd=cwd, env=env,
        )
    except subprocess.TimeoutExpired:
        return None, ""
    return proc.returncode, proc.stdout + proc.stderr


SELFTEST_OK = "self-test: OK"
# _canary_emit.guarded_main collapses every in-flight checker failure
# to this fixed line (pinned by the privacy suites); a self-test leg
# that dies without it never reached a battery (import/collection
# failure). The literal duplicates the emitter's contract: if it
# drifts, kills misclassify as errors — loud, never a false kill.
PRIVACY_FAILURE_PREFIX = "privacy canary failed: "
UNITTEST_RAN = re.compile(r"^Ran (\d+) tests? in ", re.M)


def classify_leg(dialect, rc, output):
    """Tri-state leg verdict: "pass", "kill", or "error".

    A kill requires positive evidence that tests ran and a check
    failed: the self-test's fixed failure line, or unittest's
    "Ran N>=1" plus FAILED. Anything else nonzero — collection
    errors, no tests ran, signals, timeouts, inconsistent
    output — is an infrastructure error, never a kill.
    """
    if rc is None or rc < 0:
        return "error"
    if dialect == "selftest":
        if rc == 0:
            return "pass" if SELFTEST_OK in output else "error"
        if PRIVACY_FAILURE_PREFIX in output:
            return "kill"
        return "error"
    ran = UNITTEST_RAN.search(output)
    if ran is None or int(ran.group(1)) == 0:
        return "error"
    if "FAILED" in output:
        return "kill" if rc != 0 else "error"
    if rc == 0 and re.search(r"^OK", output, re.M):
        return "pass"
    return "error"


def stage_layout(checker_text, base):
    work = Path(tempfile.mkdtemp(prefix="guard-sweep-", dir=str(base)))
    try:
        scripts = work / "scripts"
        fixture_dir = work / "crates" / "discover" / "tests" / "fixture"
        scripts.mkdir(parents=True)
        fixture_dir.mkdir(parents=True)
        (scripts / "check-capture-evidence.py").write_text(
            checker_text, encoding="utf-8")
        # The checker resolves its sibling _canary_emit via its own directory
        # (sys.path.insert(0, parent-of-__file__)), so the staged subprocess
        # copy needs it beside it — the same mutant closure
        # test_capture_privacy_redaction stages. A missing sibling fails the
        # baseline loudly (ModuleNotFoundError), never silently.
        shutil.copy(ROOT / "scripts" / "_canary_emit.py",
                    scripts / "_canary_emit.py")
        # The split-tree checker reads producer sources through
        # scripts/lib/splitsources.py (top-level import). Link the
        # import closure instead of copying it: splitsources resolves
        # its tool paths from its own location, so only the tree copy
        # reaches the Rust split tool and the producer sources. The
        # sweep mutates checker text only, never this reader.
        (scripts / "lib").mkdir(exist_ok=True)
        (scripts / "lib" / "splitsources.py").symlink_to(
            ROOT / "scripts" / "lib" / "splitsources.py")
        # The product-schema boundary loads its engine beside itself and
        # the committed schema above it, mirroring the tree layout; a
        # stage missing either fails closed at the first entry.
        shutil.copy(ROOT / "scripts" / "json_schema.py",
                    scripts / "json_schema.py")
        schemadir = work / "docs" / "schema"
        schemadir.mkdir(parents=True)
        shutil.copy(ROOT / "docs" / "schema" / "observed-profile-v3.schema.json",
                    schemadir / "observed-profile-v3.schema.json")
        shutil.copy(FIXTURE, fixture_dir / FIXTURE.name)
    except Exception:
        # Setup happens before run_suites owns the directory: a failure
        # here must still not leak scratch, and stays loud (re-raised).
        shutil.rmtree(work, ignore_errors=True)
        raise
    return work


def run_suites(checker_text, base, suites):
    """Run the committed canary suite against a checker text.

    Returns (killed, detail): killed when some leg reports a failed
    check (tri-state classify_leg, not bare rc). A timeout or
    infrastructure failure raises SweepError.
    """
    work = stage_layout(checker_text, base)
    checker = work / "scripts" / "check-capture-evidence.py"
    results = []
    try:
        if suites in ("all", "selftest"):
            # cwd=ROOT: the self-test reads tree-relative producer
            # sources; the checker and fixture under test resolve via
            # __file__ to the temp layout.
            # The self-test reads split discover sources through the
            # Rust split tool, which validates the child graph; that
            # validation must stay on (P11SCOPE_SPLIT_TOOL=off skips
            # declared-child checks), so an ambient override is dropped
            # rather than inherited. The nightly job installs the pinned
            # toolchain for it.
            rc, output = run(
                [sys.executable, "-I", str(checker), "--self-test"],
                cwd=str(ROOT),
                env={**{k: v for k, v in os.environ.items()
                        if k != "P11SCOPE_SPLIT_TOOL"},
                     "TMPDIR": str(work)},
                timeout=SUITE_TIMEOUT,
            )
            verdict = classify_leg("selftest", rc, output)
            if verdict == "error":
                raise SweepError(f"self-test leg failed to run: rc={rc}")
            results.append(("selftest", rc, verdict))
        if suites in ("all", "canary"):
            for bits in (64, 32):
                rc, output = run(
                    [sys.executable, "-I", str(TESTFILE),
                     "--target-bits", str(bits), *CANARY_TEST_CLASSES],
                    cwd=str(ROOT),
                    env={**os.environ, "TMPDIR": str(work),
                         "P11SCOPE_CAPTURE_CHECKER_OVERRIDE": str(checker)},
                    timeout=SUITE_TIMEOUT,
                )
                verdict = classify_leg("canary", rc, output)
                if verdict == "error":
                    raise SweepError(
                        f"canary{bits} leg failed to run: rc={rc}")
                results.append((f"canary{bits}", rc, verdict))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    failed = [name for name, _, verdict in results if verdict == "kill"]
    detail = ",".join(f"{name}={rc}" for name, rc, _ in results)
    return bool(failed), detail


def main(argv):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("-v", "--verbose", action="count", default=0)
    parser.add_argument("--workers", type=int, default=None)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--guard", type=int, default=None)
    parser.add_argument("--suite", choices=("all", "selftest", "canary"),
                        default="all")
    parser.add_argument("--write-baseline", action="store_true")
    args, _ = parser.parse_known_args(argv)
    if args.write_baseline and (
            args.guard is not None or args.suite != "all"):
        print("sweep broken: --write-baseline needs a full run")
        return 2
    source = read_source_text(CHECKER)
    source_lines = source.splitlines(keepends=True)
    try:
        guards, info = enumerate_guards(source)
    except SweepError as error:
        print(f"sweep broken: {error}")
        return 2
    except (OSError, SyntaxError) as error:
        print(f"sweep broken: cannot enumerate guards: {error}")
        return 2
    baseline, generated = {}, {}
    subset = args.guard is not None or args.suite != "all"
    if not args.write_baseline and not args.list and not subset:
        try:
            baseline, generated = load_baseline()
        except SweepError as error:
            print(f"sweep broken: {error}")
            return 2
    if args.list:
        try:
            baseline, generated = load_baseline()
        except SweepError as error:
            print(f"list: baseline unavailable ({error}); "
                  "guards unmarked")
            baseline, generated = {}, {}
    by_routing = {}
    for guard in guards:
        by_routing.setdefault(guard[4], 0)
        by_routing[guard[4]] += 1
    print(f"enumerated {len(guards)} guards in "
          f"{len({name for name, _, _, _, _, _ in guards})} functions; "
          f"scope {len(info['scope'])} functions; "
          + ", ".join(f"{count} {routing}"
                      for routing, count in sorted(by_routing.items())))
    print("induced lane branches: " + ", ".join(
        f"{lane}={'matrix' if reaches else 'other-gate'}"
        for lane, reaches in info["labels"]))
    if generated:
        print(f"baseline from {generated.get('from_sha')} "
              f"({generated.get('utc')})")
    if args.list:
        for index, (func, lineno, end, kind, routing, gid) in enumerate(guards):
            head = source_lines[lineno - 1].strip()[:60]
            record = baseline.get(gid)
            mark = (record["status"][:1] if record else "-")
            print(f"{index:3d} {func}:{lineno}-{end} {kind} "
                  f"[{routing}/{mark}] :: {head}")
        print(f"---- baseline: {len(baseline)} records ----")
        return 0
    base = Path(os.environ.get("TMPDIR", "/tmp"))
    base.mkdir(parents=True, exist_ok=True)
    if args.guard is not None and not 0 <= args.guard < len(guards):
        print(f"no guard {args.guard} (0-{len(guards) - 1})")
        return 2
    selected = (
        [guards[args.guard]] if args.guard is not None else guards
    )
    # Baselines: the committed suite must be green before any removal,
    # and the temp layout must run it green unmutated.
    try:
        killed, detail = run_suites(source, base, args.suite)
    except SweepError as error:
        print(f"sweep broken: {error}")
        return 2
    if killed:
        print(f"suite baseline is red ({detail}): "
              "fix the suite before sweeping")
        return 2
    print(f"suite baseline green ({detail})")
    workers = args.workers or min(16, os.cpu_count() or 8)
    if args.guard is not None:
        workers = 1

    def one(guard):
        mutated = "".join(remove_guard(source_lines, guard))
        try:
            ast.parse(mutated)
        except SyntaxError as error:
            return (guard, "ERROR", f"mutant is not syntax: {error}")
        try:
            killed, detail = run_suites(mutated, base, args.suite)
        except SweepError as error:
            return (guard, "ERROR", str(error))
        if killed:
            return (guard, "KILLED", detail)
        return (guard, "SURVIVED", detail)

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        future_of = {pool.submit(one, guard): guard for guard in selected}
        for future in concurrent.futures.as_completed(future_of):
            guard, status, detail = future.result()
            results.append((guard, status, detail))
            print(json.dumps(guard_record(guard, status, detail)),
                  flush=True)
    # Self-check: the swept set must equal the collected set.
    if args.guard is None:
        ran = {guard[5] for guard, _, _ in results}
        collected = {guard[5] for guard in guards}
        if ran != collected:
            missing = sorted(collected - ran)
            extra = sorted(ran - collected)
            print(f"sweep broken: swept != collected "
                  f"(missing={missing} extra={extra})")
            return 2
    errors = sum(1 for _, status, _ in results if status == "ERROR")
    if args.guard is not None or args.suite != "all":
        # Subset runs print records without verdicts (the baseline
        # compares full runs only); harness errors still fail.
        print(f"---- subset: {len(results)} records, "
              f"errors {errors} ----")
        return 2 if errors else 0
    if args.write_baseline:
        try:
            payload = baseline_from_results(results)
        except SweepError as error:
            print(f"sweep broken: {error}")
            return 2
        try:
            old, _ = load_baseline()
        except SweepError as error:
            print(f"write: no old baseline to diff ({error})")
        else:
            for line in baseline_delta(old, payload["guards"]):
                print(line)
        path = ROOT / BASELINE_FILE
        path.write_text(json.dumps(payload, indent=2) + "\n",
                        encoding="utf-8")
        counts = payload["generated"]["counts"]
        print(f"---- baseline written: {len(results)} guards, "
              f"killed {counts['killed']}, "
              f"survivors {counts['survivors']} ----")
        return 0
    return report_verdict(results, baseline, selected)


def report_verdict(results, baseline, selected):
    """Print the gate verdict for a full run's results (rc 1 on any
    failure, else 0). Extracted so the verdict path is unit-pinned
    without a full sweep (a missing return here fails the gate)."""
    verdict = evaluate_results(results, baseline)
    results.sort(key=lambda item: selected.index(item[0]))
    print("----")
    for note in verdict["notes"]:
        print(note)
    for failure in verdict["failures"]:
        print(failure)
    print(f"killed {verdict['killed']}/{len(results)}; "
          f"survived {verdict['survived']}; "
          f"errors {verdict['errors']}; "
          f"failures {len(verdict['failures'])}")
    return 1 if verdict["failures"] else 0


def baseline_delta(old, new):
    """Old-vs-new baseline lines for --write-baseline (loud, never
    refusing: regenerating is the explicit owner act, but a
    killed→survives regression must be visible, not masked)."""
    lines = []
    for gid in sorted(set(old) - set(new)):
        lines.append(f"delta-gone {gid} "
                     f"was-{old[gid]['status']}")
    for gid in sorted(set(new) - set(old)):
        lines.append(f"delta-new {gid} is-{new[gid]['status']}")
    for gid in sorted(set(old) & set(new)):
        was, is_now = old[gid]["status"], new[gid]["status"]
        if was != is_now:
            lines.append(f"delta-flip {gid} was-{was} is-{is_now}")
    return lines


RESULT_STATUSES = ("KILLED", "SURVIVED", "ERROR")


def evaluate_results(results, baseline):
    """Verdicts against the committed baseline: a baseline kill that
    survives fails, a new survivor fails, a lane-owned survivor
    fails, and any ERROR or unknown status fails; a
    baseline-survivor-to-kill flip and a gone guard pass with an
    info line, and a new guard that kills passes silently."""
    failures = []
    notes = []
    for guard, status, detail in results:
        func, lineno, _, kind, routing, gid = guard
        if status not in RESULT_STATUSES:
            failures.append(
                f"BAD-STATUS {func}:{lineno} {kind} [{status}]")
            continue
        if status == "ERROR":
            failures.append(f"ERROR {func}:{lineno} {kind} ({detail})")
        elif status == "KILLED":
            if baseline.get(gid, {}).get("status") == "SURVIVOR":
                notes.append(f"new-kill {gid}")
        elif routing == "lane-owned":
            failures.append(
                f"LANE-SURVIVOR {func}:{lineno} {kind} ({detail})")
        elif baseline.get(gid, {}).get("status") == "KILLED":
            failures.append(
                f"BASELINE-KILLED-NOW-SURVIVES {func}:{lineno} "
                f"{kind} [{gid}] ({detail})")
        elif gid not in baseline:
            failures.append(
                f"NEW-SURVIVOR {func}:{lineno} {kind} [{routing}] "
                f"[{gid}] ({detail})")
    ran = {guard[5] for guard, _, _ in results}
    for gid in sorted(set(baseline) - ran):
        notes.append(f"gone-guard {gid}")
    return {
        "failures": failures,
        "notes": notes,
        "killed": sum(1 for _, status, _ in results
                      if status == "KILLED"),
        "survived": sum(1 for _, status, _ in results
                        if status == "SURVIVED"),
        "errors": sum(1 for _, status, _ in results
                      if status == "ERROR"),
    }


class GuardRemovalSweepTests(unittest.TestCase):
    def test_sweep_gate_is_green(self):
        self.assertEqual(main([]), 0)


class ListCommandTests(unittest.TestCase):
    def test_list_with_broken_baseline_warns_and_lists_unmarked(self):
        # --list never rewrites and never masks: a broken baseline
        # prints its error loudly, then lists guards unmarked.
        real = load_baseline

        def broken():
            raise SweepError("no baseline here")

        globals()["load_baseline"] = broken
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--list"]), 0)
        finally:
            globals()["load_baseline"] = real
        body = out.getvalue()
        self.assertIn(
            "list: baseline unavailable (no baseline here)", body)
        self.assertIn("derive_matrix_manifest_records", body)
        self.assertRegex(body, r"/-\] :: ")

    def test_write_baseline_refuses_subset_runs(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(
                main(["--write-baseline", "--guard", "0"]), 2)
        self.assertIn("--write-baseline needs a full run",
                      out.getvalue())


class MainWiringTests(unittest.TestCase):
    # The main -> report_verdict wiring is pinned without a full
    # sweep: stubbed legs over a 2-guard synthetic enumeration
    # assert the gate rc in milliseconds.
    GUARDS = (
        ("f", 1, 1, "assert", "platform",
         "f:assert:abcdefabcdef12:0"),
        ("f", 2, 2, "assert", "platform",
         "f:assert:abcdefabcdef13:0"),
    )

    def _run_main(self, per_guard):
        calls = []

        def fake_enumerate(source, source_name=CHECKER_REL):
            return (list(self.GUARDS),
                    {"scope": {"f"}, "labels": []})

        def fake_baseline():
            return ({guard[5]: {"status": "KILLED"}
                     for guard in self.GUARDS}, {})

        def fake_run(checker_text, base, suites):
            calls.append(checker_text)
            if len(calls) == 1:
                return (False, "selftest=0,canary64=0,canary32=0")
            return per_guard

        saved = {name: globals()[name] for name in (
            "enumerate_guards", "load_baseline", "run_suites")}
        globals()["enumerate_guards"] = fake_enumerate
        globals()["load_baseline"] = fake_baseline
        globals()["run_suites"] = fake_run
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main([])
        finally:
            globals().update(saved)
        return rc, out.getvalue()

    def test_main_returns_1_on_baseline_killed_now_survives(self):
        rc, body = self._run_main(
            (False, "selftest=0,canary64=0,canary32=0"))
        self.assertEqual(rc, 1)
        self.assertIn("BASELINE-KILLED-NOW-SURVIVES", body)

    def test_main_returns_0_on_a_clean_gate(self):
        rc, body = self._run_main(
            (True, "selftest=1,canary64=0,canary32=0"))
        self.assertEqual(rc, 0)
        self.assertIn("killed 2/2", body)


class StageLayoutCleanupTests(unittest.TestCase):
    def test_setup_failure_removes_workdir_and_reraises(self):
        tmpdir = Path(os.environ.get("TMPDIR", "/tmp"))
        tmpdir.mkdir(parents=True, exist_ok=True)
        base = Path(tempfile.mkdtemp(prefix="stage-cleanup-", dir=str(tmpdir)))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        before = set(base.iterdir())
        global FIXTURE
        saved, FIXTURE = FIXTURE, base / "no-such-fixture.c"
        try:
            with self.assertRaises(FileNotFoundError):
                stage_layout("pass\n", base)
        finally:
            FIXTURE = saved
        self.assertEqual(set(base.iterdir()), before)


_IDENTITY_SOURCE = '''\
def matrix_fixture_probe(document):
    return document


def exact_matrix_observation(document):
    assert document["ok"] is True


def helper(document):
    assert check(document,
                 "one")
    assert check(document,
                 "two")


def validate_canary(document):
    helper(document)


def validate_induced(lane, document):
    if lane == "G4":
        exact_matrix_observation(document)
        helper(document)
'''


def _identity_source_with(body_one, body_two):
    lines = _IDENTITY_SOURCE.splitlines(keepends=True)
    lines[10] = body_one
    lines[12] = body_two
    return "".join(lines)


_CONDITION_SOURCE = '''\
def matrix_fixture_probe(document):
    return document


def exact_matrix_observation(document):
    assert document["ok"] is True


def helper(document):
    assert check(document, "a b")
    assert check(document, "c")


def validate_canary(document):
    helper(document)


def validate_induced(lane, document):
    if lane == "G4":
        exact_matrix_observation(document)
        helper(document)
'''


def _condition_source_with(first):
    lines = _CONDITION_SOURCE.splitlines(keepends=True)
    lines[9] = first
    return "".join(lines)


def _identity_source_indented():
    lines = _IDENTITY_SOURCE.splitlines(keepends=True)
    lines[9:11] = ['    if True:\n',
                   '        assert check(document,\n',
                   '                     "one")\n']
    return "".join(lines)


def _helper_guards(source):
    guards, _ = enumerate_guards(source, source_name="<synthetic>")
    return sorted((guard for guard in guards if guard[0] == "helper"),
                  key=lambda guard: guard[1])


_NESTED_SOURCE = '''\
def matrix_fixture_probe(document):
    return document


def exact_matrix_observation(document):
    assert document["ok"] is True


def helper(document):
    assert check(document,
                 "outer")

    def live_nested(document):
        assert check(document,
                     "nested")

    def dead_nested(document):
        return None


def validate_canary(document):
    helper(document)


def validate_induced(lane, document):
    if lane == "G4":
        exact_matrix_observation(document)
        helper(document)
'''

_NESTED_SPAN = ('        assert check(document,\n'
                '                     "nested")\n')


def _nested_source_moved():
    # The live_nested assert moved byte-identically into the
    # never-called dead_nested sibling.
    lines = _NESTED_SOURCE.splitlines(keepends=True)
    moved = lines[13:15]
    assert "".join(moved) == _NESTED_SPAN
    assert lines[17] == "        return None\n"
    lines[13:15] = ["        pass\n"]
    lines[17:18] = moved
    return "".join(lines)


def _nested_source_twinned():
    # Both nested siblings hold the byte-identical assert.
    lines = _NESTED_SOURCE.splitlines(keepends=True)
    assert "".join(lines[13:15]) == _NESTED_SPAN
    assert lines[17] == "        return None\n"
    lines[17:18] = lines[13:15]
    return "".join(lines)


def _guards_with_span(source, text):
    guards, _ = enumerate_guards(source, source_name="<synthetic>")
    lines = source.splitlines(keepends=True)
    return [guard for guard in guards
            if "".join(lines[guard[1] - 1: guard[2]]) == text]


def _span_texts(source):
    guards, _ = enumerate_guards(source, source_name="<synthetic>")
    lines = source.splitlines(keepends=True)
    return {
        guard[5]: "".join(lines[guard[1] - 1: guard[2]])
        for guard in guards
    }


class _fake_root:
    """Point ROOT/BASELINE_FILE at a temp baseline file."""

    def __init__(self, testcase, payload, raw=False):
        self.testcase = testcase
        self.payload = payload
        self.raw = raw

    def __enter__(self):
        tmp = tempfile.TemporaryDirectory()
        self.testcase.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "baseline.json"
        text = (self.payload if self.raw
                else json.dumps(self.payload))
        path.write_text(text, encoding="utf-8")
        self.saved = (ROOT, BASELINE_FILE)
        globals()["ROOT"] = Path(tmp.name)
        globals()["BASELINE_FILE"] = "baseline.json"
        return path

    def __exit__(self, *exc):
        globals()["ROOT"], globals()["BASELINE_FILE"] = self.saved
        return False


class GuardIdentityTests(unittest.TestCase):
    def test_interior_rewrite_changes_identity(self):
        before = _span_texts(_IDENTITY_SOURCE)
        after = _span_texts(_identity_source_with(
            '                 "one-rewritten")\n', '                 "two")\n'))
        self.assertEqual(len(before), len(after))
        self.assertNotEqual(set(before), set(after))
        # Same first lines, so a head-hash scheme would alias them.
        heads = {
            text.split("\n")[0] for text in
            list(before.values()) + list(after.values())
        }
        self.assertIn('    assert check(document,', heads)

    def test_reorder_preserves_statement_identity(self):
        before = _span_texts(_IDENTITY_SOURCE)
        swapped = _span_texts(_identity_source_with(
            '                 "two")\n', '                 "one")\n'))
        # Same multiset of IDs, and every ID still denotes the same
        # statement: verdicts track statements, never positions. A
        # head-hash-plus-position scheme transfers them here.
        self.assertEqual(set(before), set(swapped))
        for gid, text in before.items():
            self.assertEqual(swapped[gid], text)

    def test_whitespace_inside_condition_string_loses_verdict(self):
        # A survivor rewritten only inside a string literal ("a b"
        # -> "a  b") is a NEW guard: the old baseline record does
        # not transfer, and a surviving mutant fails as
        # NEW-SURVIVOR instead of inheriting SURVIVOR.
        before = _helper_guards(_CONDITION_SOURCE)
        after = _helper_guards(_condition_source_with(
            '    assert check(document, "a  b")\n'))
        self.assertEqual(len(before), 2)
        self.assertEqual(len(after), 2)
        self.assertNotEqual(before[0][5], after[0][5])
        self.assertEqual(before[1][5], after[1][5])
        baseline = {before[0][5]: {"status": "SURVIVOR"}}
        verdict = evaluate_results([(after[0], "SURVIVED", "d")],
                                   baseline)
        self.assertEqual(len(verdict["failures"]), 1)
        self.assertIn("NEW-SURVIVOR", verdict["failures"][0])
        self.assertIn(f"gone-guard {before[0][5]}", verdict["notes"])

    def test_whitespace_inside_message_string_changes_identity(self):
        before = _span_texts(_IDENTITY_SOURCE)
        after = _span_texts(_identity_source_with(
            '                 "o ne")\n', '                 "two")\n'))
        self.assertEqual(len(before), len(after))
        self.assertNotEqual(set(before), set(after))

    def test_indentation_change_changes_identity(self):
        # Moving a guard deeper (control-flow movement) changes its
        # exact span bytes; the untouched sibling keeps its ID.
        before = _helper_guards(_IDENTITY_SOURCE)
        after = _helper_guards(_identity_source_indented())
        self.assertEqual(len(before), 2)
        self.assertEqual(len(after), 2)
        self.assertNotEqual(before[0][5], after[0][5])
        self.assertEqual(before[1][5], after[1][5])

    def test_trailing_whitespace_changes_identity(self):
        source = _IDENTITY_SOURCE.replace(
            '    assert document["ok"] is True\n',
            '    assert document["ok"] is True  \n')
        before = _span_texts(_IDENTITY_SOURCE)
        after = _span_texts(source)
        self.assertEqual(len(before), len(after))
        self.assertNotEqual(set(before), set(after))

    def test_unrelated_edit_keeps_guard_identity(self):
        # Identity never depends on position: a comment shifting
        # every line number, and a reworded non-guard statement,
        # keep all guard IDs (and their verdicts).
        shifted = "# comment\n" + _IDENTITY_SOURCE
        self.assertEqual(set(_span_texts(shifted)),
                         set(_span_texts(_IDENTITY_SOURCE)))
        reworded = _IDENTITY_SOURCE.replace(
            "    return document\n", "    return (document)\n")
        self.assertEqual(set(_span_texts(reworded)),
                         set(_span_texts(_IDENTITY_SOURCE)))

    def test_relocation_into_dead_nested_helper_loses_verdict(self):
        # A guard moved byte-identically from a live nested helper
        # into a never-called sibling helper is a NEW guard: the
        # old baseline record does not transfer.
        before = _guards_with_span(_NESTED_SOURCE, _NESTED_SPAN)
        after = _guards_with_span(_nested_source_moved(), _NESTED_SPAN)
        self.assertEqual(len(before), 1)
        self.assertEqual(len(after), 1)
        self.assertNotEqual(before[0][5], after[0][5])
        baseline = {before[0][5]: {"status": "SURVIVOR"}}
        verdict = evaluate_results([(after[0], "SURVIVED", "d")],
                                   baseline)
        self.assertEqual(len(verdict["failures"]), 1)
        self.assertIn("NEW-SURVIVOR", verdict["failures"][0])
        self.assertIn(f"gone-guard {before[0][5]}", verdict["notes"])

    def test_same_bytes_in_two_items_have_two_identities(self):
        found = _guards_with_span(_nested_source_twinned(),
                                  _NESTED_SPAN)
        self.assertEqual(len(found), 2)
        first = found[0][5].split(":")[-2]
        second = found[1][5].split(":")[-2]
        self.assertNotEqual(first, second)

    def test_relocated_real_survivor_loses_its_verdict(self):
        # Real-tree exhibit: uint(value, U32_MAX, label) in
        # module_ref of exact_profile_v3_selection (a baseline
        # SURVIVOR) moved byte-identically into a never-called
        # nested helper of the same outer function.
        source = CHECKER.read_bytes().decode("utf-8")
        lines = source.splitlines(keepends=True)
        span = "        uint(value, U32_MAX, label)\n"
        at = [index for index, line in enumerate(lines)
              if line == span]
        self.assertEqual(len(at), 1)
        old_line = at[0]
        guards, _ = enumerate_guards(source)
        original = [guard for guard in guards
                    if guard[1] == old_line + 1]
        self.assertEqual(len(original), 1)
        original = original[0]
        mutated = lines[:old_line] + lines[old_line + 1:]
        self.assertIn("require(value < len(modules)",
                      mutated[old_line])
        helper = ["\n", "    def dead_nested_helper():\n", span]
        mutated = (mutated[: old_line + 1] + helper
                   + mutated[old_line + 1:])
        ast.parse("".join(mutated))
        moved, _ = enumerate_guards("".join(mutated))
        old_ids = {guard[5] for guard in guards}
        moved_ids = {guard[5] for guard in moved}
        self.assertNotIn(original[5], moved_ids)
        new = [guard for guard in moved
               if guard[5] not in old_ids]
        self.assertEqual(len(new), 1)
        verdict = evaluate_results(
            [(new[0], "SURVIVED",
              "selftest=0,canary64=0,canary32=0")],
            {original[5]: {"status": "SURVIVOR"}})
        self.assertEqual(len(verdict["failures"]), 1)
        self.assertIn("NEW-SURVIVOR", verdict["failures"][0])
        self.assertIn(f"gone-guard {original[5]}", verdict["notes"])

    def test_read_source_text_preserves_crlf(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "crlf.py"
        path.write_bytes(b"x = 1\r\ny = 2\r\n")
        self.assertEqual(read_source_text(path),
                         "x = 1\r\ny = 2\r\n")

    def test_main_reads_checker_through_byte_faithful_read(self):
        calls = []
        real = globals()["read_source_text"]

        def spy(path):
            calls.append(path)
            return real(path)

        globals()["read_source_text"] = spy
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--list"]), 0)
        finally:
            globals()["read_source_text"] = real
        self.assertEqual(calls, [CHECKER])

    def test_crlf_span_bytes_change_identity(self):
        lf_guards, _ = enumerate_guards(
            _IDENTITY_SOURCE, source_name="<synthetic>")
        crlf_guards, _ = enumerate_guards(
            _IDENTITY_SOURCE.replace("\n", "\r\n"),
            source_name="<synthetic>")
        self.assertEqual(len(lf_guards), len(crlf_guards))
        self.assertNotEqual({guard[5] for guard in lf_guards},
                            {guard[5] for guard in crlf_guards})

    def test_identical_twins_disambiguated(self):
        twins = _identity_source_with(
            '                 "same")\n', '                 "same")\n')
        guards, _ = enumerate_guards(twins, source_name="<synthetic>")
        ids = sorted(guard[5] for guard in guards
                     if guard[0] == "helper")
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(set(ids)), 2)
        self.assertTrue(ids[0].endswith(":0"))
        self.assertTrue(ids[1].endswith(":1"))

    def test_baseline_record_fingerprint_must_match_its_key(self):
        baseline = {
            "generated": {"from_sha": "x" * 40, "utc": "t",
                          "guards": 1,
                          "counts": {"killed": 0, "survivors": 1}},
            "guards": {
                "f:assert:abcdefabcdef12:0": {
                    "status": "SURVIVOR", "routing": "platform",
                    "func": "f", "lineno": 1,
                    "fingerprint": "000000000000"},
            },
        }
        with _fake_root(self, baseline):
            with self.assertRaisesRegex(
                    SweepError, "malformed baseline record"):
                load_baseline()

    def test_baseline_round_trip_through_load(self):
        guard = ("f", 10, 10, "assert", "platform",
                 "f:assert:abcdefabcdef12:0")
        payload = baseline_from_results([(guard, "KILLED", "selftest=1")])
        with _fake_root(self, payload):
            loaded, generated = load_baseline()
        self.assertEqual(
            loaded["f:assert:abcdefabcdef12:0"]["status"], "KILLED")
        self.assertEqual(
            loaded["f:assert:abcdefabcdef12:0"]["fingerprint"],
            "abcdefabcdef12")
        self.assertEqual(generated["counts"]["killed"], 1)


def _strict_record(status="KILLED", **over):
    record = {"status": status, "routing": "platform", "func": "f",
              "lineno": 10, "fingerprint": "abcdefabcdef12"}
    record.update(over)
    return record


def _strict_payload(records):
    killed = sum(1 for record in records.values()
                 if record["status"] == "KILLED")
    return {
        "generated": {
            "from_sha": "x" * 40, "utc": "t",
            "guards": len(records),
            "counts": {"killed": killed,
                       "survivors": len(records) - killed},
        },
        "guards": records,
    }


class BaselineLoadingTests(unittest.TestCase):
    def test_duplicate_killed_then_survivor_row_is_refused(self):
        # The duplicate SURVIVOR row must not silently win over
        # the KILLED row: strict loading refuses the file.
        killed = json.dumps(_strict_record("KILLED"))
        survivor = json.dumps(_strict_record("SURVIVOR"))
        text = ('{"generated": {"from_sha": "' + "x" * 40 + '", '
                '"utc": "t", "guards": 1, '
                '"counts": {"killed": 0, "survivors": 1}}, '
                '"guards": {"f:assert:abcdefabcdef12:0": '
                + killed + ', "f:assert:abcdefabcdef12:0": '
                + survivor + "}}")
        with _fake_root(self, text, raw=True):
            with self.assertRaisesRegex(
                    SweepError, "duplicate baseline key"):
                load_baseline()

    def test_duplicate_keys_in_nested_objects_are_refused(self):
        text = ('{"generated": {"from_sha": "' + "x" * 40 + '", '
                '"utc": "t", "guards": 0, '
                '"counts": {"killed": 0, "survivors": 0}, '
                '"counts": {"killed": 0, "survivors": 0}}, '
                '"guards": {}}')
        with _fake_root(self, text, raw=True):
            with self.assertRaisesRegex(
                    SweepError, "duplicate baseline key"):
                load_baseline()
        record = json.dumps(_strict_record())[:-1] + (
            ', "status": "SURVIVOR"}')
        text = ('{"generated": {"from_sha": "' + "x" * 40 + '", '
                '"utc": "t", "guards": 1, '
                '"counts": {"killed": 0, "survivors": 1}}, '
                '"guards": {"f:assert:abcdefabcdef12:0": '
                + record + "}}")
        with _fake_root(self, text, raw=True):
            with self.assertRaisesRegex(
                    SweepError, "duplicate baseline key"):
                load_baseline()

    def test_unknown_fields_are_refused(self):
        records = {"f:assert:abcdefabcdef12:0": _strict_record(
            note="hand-added")}
        with _fake_root(self, _strict_payload(records)):
            with self.assertRaisesRegex(
                    SweepError, "malformed baseline record"):
                load_baseline()
        payload = _strict_payload(
            {"f:assert:abcdefabcdef12:0": _strict_record()})
        payload["generated"]["extra"] = 1
        with _fake_root(self, payload):
            with self.assertRaisesRegex(
                    SweepError, "generated block is malformed"):
                load_baseline()

    def test_wrong_types_are_refused(self):
        bad_records = [
            _strict_record(lineno="10"),
            _strict_record(lineno=True),
            _strict_record(status="killed"),
            _strict_record(fingerprint=12),
            _strict_record(routing=None),
        ]
        for index, record in enumerate(bad_records):
            with self.subTest(index=index):
                records = {"f:assert:abcdefabcdef12:0": record}
                with _fake_root(self, _strict_payload(records)):
                    with self.assertRaises(SweepError):
                        load_baseline()
        payload = _strict_payload(
            {"f:assert:abcdefabcdef12:0": _strict_record()})
        payload["generated"]["counts"]["killed"] = "1"
        with _fake_root(self, payload):
            with self.assertRaisesRegex(
                    SweepError, "generated block is malformed"):
                load_baseline()

    def test_committed_baseline_loads_strict(self):
        # The real baseline file satisfies the strict loader:
        # 800 records reconciling with the generated counts.
        guards, generated = load_baseline()
        self.assertEqual(len(guards), 800)
        self.assertEqual(generated["guards"], 800)


def _leg_matrix():
    fail = ("x: OK\nRan 3 tests in 0.1s\n\n"
            "FAILED (failures=1)\n")
    errors = ("x: ok\nRan 3 tests in 0.1s\n\n"
              "FAILED (errors=1)\n")
    passed = ("x: OK\nRan 3 tests in 0.1s\n\nOK\n")
    return [
        # (dialect, rc, output, verdict)
        ("selftest", 0, "a: OK\nself-test: OK\n", "pass"),
        ("selftest", 0, "", "error"),
        ("selftest", 1, "privacy canary failed: 1 hits in 1 "
         "files; diagnostics withheld\n", "kill"),
        ("selftest", 1, "Traceback (most recent call last):\n"
         "ModuleNotFoundError: No module named 'x'\n", "error"),
        ("selftest", -9, "", "error"),
        ("selftest", None, "", "error"),
        ("canary", 0, passed, "pass"),
        ("canary", 1, fail, "kill"),
        ("canary", 1, errors, "kill"),
        ("canary", 1, "Traceback (most recent call last):\n"
         "ModuleNotFoundError: No module named 'x'\n", "error"),
        ("canary", 5, "Ran 0 tests in 0.0s\n\nNO TESTS RAN\n",
         "error"),
        ("canary", 0, "Ran 0 tests in 0.0s\n\nOK\n", "error"),
        ("canary", -11, "", "error"),
        ("canary", None, "", "error"),
        ("canary", 0, fail, "error"),
        ("canary", 1, passed, "error"),
    ]


class LegClassificationTests(unittest.TestCase):
    def test_leg_matrix(self):
        for dialect, rc, output, verdict in _leg_matrix():
            with self.subTest(dialect=dialect, rc=rc):
                self.assertEqual(
                    classify_leg(dialect, rc, output), verdict)

    def test_run_suites_wires_the_classifier(self):
        script = iter([
            (0, "a: OK\nself-test: OK\n"),
            (1, "Ran 2 tests in 0.1s\n\nFAILED (failures=1)\n"),
            (0, "Ran 2 tests in 0.1s\n\nOK\n"),
        ])
        real_run = globals()["run"]
        globals()["run"] = lambda *a, **k: next(script)
        try:
            tmpdir = Path(os.environ.get("TMPDIR", "/tmp"))
            tmpdir.mkdir(parents=True, exist_ok=True)
            base = Path(tempfile.mkdtemp(
                prefix="classifier-", dir=str(tmpdir)))
            self.addCleanup(shutil.rmtree, base, ignore_errors=True)
            killed, detail = run_suites("pass\n", base, "all")
        finally:
            globals()["run"] = real_run
        self.assertTrue(killed)
        self.assertEqual(detail, "selftest=0,canary64=1,canary32=0")

    def test_selftest_leg_keeps_the_rust_split_tool_on(self):
        # Killing test: an ambient P11SCOPE_SPLIT_TOOL=off must never
        # reach the self-test leg (it would skip child-graph validation).
        seen = []

        def stub(cmd, cwd, env, timeout):
            # Record only the variable under test: a failure message must
            # never render the whole process environment.
            seen.append(env.get("P11SCOPE_SPLIT_TOOL"))
            if "--self-test" in cmd:
                return 0, "self-test: OK\n"
            return 0, "Ran 1 test in 0.1s\n\nOK\n"

        real_run = globals()["run"]
        globals()["run"] = stub
        saved = os.environ.get("P11SCOPE_SPLIT_TOOL")
        os.environ["P11SCOPE_SPLIT_TOOL"] = "off"
        try:
            tmpdir = Path(os.environ.get("TMPDIR", "/tmp"))
            tmpdir.mkdir(parents=True, exist_ok=True)
            base = Path(tempfile.mkdtemp(
                prefix="classifier-", dir=str(tmpdir)))
            self.addCleanup(shutil.rmtree, base, ignore_errors=True)
            run_suites("pass\n", base, "selftest")
        finally:
            globals()["run"] = real_run
            if saved is None:
                os.environ.pop("P11SCOPE_SPLIT_TOOL", None)
            else:
                os.environ["P11SCOPE_SPLIT_TOOL"] = saved
        self.assertEqual(len(seen), 1)
        self.assertIsNone(seen[0])

    def test_nightly_installs_the_split_tool_build_inputs_before_the_sweep(self):
        # The tool-on self-test builds the p11scope lib and its build.rs
        # (BPF objects): every input the `scripts` job installs for that
        # must precede the sweep step, in the nightly too.
        text = (ROOT / ".github" / "workflows"
                / "guard-sweep-nightly.yml").read_text(encoding="utf-8")
        sweep = text.find("run-python-suites.py test_guard_removal_sweep.py")
        self.assertGreater(sweep, 0)
        for needle in (
            'rustup toolchain install "$(cat .release-rust-version)"',
            "rustup toolchain install nightly-2026-05-20 --profile minimal"
            " --component rust-src",
            "apt-get install -y clang-18 gcc gcc-multilib libseccomp-dev llvm",
            'cargo +"$(cat .release-rust-version)" install bpf-linker'
            ' --version "$CI_TOOL_BPF_LINKER" --locked',
            "python3 -I scripts/prepare-dependencies.py",
        ):
            with self.subTest(needle=needle):
                at = text.find(needle)
                self.assertGreater(at, 0)
                self.assertLess(at, sweep)
        self.assertIn("CI_TOOL_BPF_LINKER: 0.10.4", text)
        self.assertNotIn("P11SCOPE_SPLIT_TOOL", text)

    def test_nightly_sweep_step_outlasts_the_runner_default_timeout(self):
        # The full sweep exceeds the runner's 900 s per-suite default
        # (run 50439594992 died there): the sweep step carries its own
        # override, below the job timeout, and the runner default stays.
        text = (ROOT / ".github" / "workflows"
                / "guard-sweep-nightly.yml").read_text(encoding="utf-8")
        step = re.search(
            r'- env:\n\s+P11SCOPE_PYTHON_SUITE_TIMEOUT: "(\d+)"\n'
            r'\s+run: python3 -I scripts/run-python-suites.py '
            r'test_guard_removal_sweep.py\n', text)
        self.assertIsNotNone(step)
        job = re.search(r"timeout-minutes: (\d+)", text)
        self.assertIsNotNone(job)
        self.assertGreater(int(step.group(1)), 900)
        self.assertLess(int(step.group(1)), int(job.group(1)) * 60)

    def test_run_suites_raises_on_error_legs(self):
        for legs in ([(1, "Traceback:\nModuleNotFoundError\n")],
                      [(0, "Ran 0 tests in 0.0s\n\nOK\n")],
                      [(None, "")]):
            script = iter(legs)

            def stub(*args, **kwargs):
                try:
                    return next(script)
                except StopIteration:
                    return (0, "Ran 1 test in 0.1s\n\nOK\n")

            real_run = globals()["run"]
            globals()["run"] = stub
            try:
                tmpdir = Path(os.environ.get("TMPDIR", "/tmp"))
                tmpdir.mkdir(parents=True, exist_ok=True)
                base = Path(tempfile.mkdtemp(
                    prefix="classifier-", dir=str(tmpdir)))
                self.addCleanup(shutil.rmtree, base, ignore_errors=True)
                with self.subTest(legs=legs):
                    with self.assertRaises(SweepError):
                        run_suites("pass\n", base, "selftest")
            finally:
                globals()["run"] = real_run


def _verdict_guard(gid, routing="platform"):
    return ("func", 1, 1, "assert", routing, gid)


def _verdict_baseline(*records):
    return {gid: {"status": status} for gid, status in records}


class VerdictLogicTests(unittest.TestCase):
    def test_killed_cells_pass(self):
        baseline = _verdict_baseline(
            ("k1", "KILLED"), ("k2", "SURVIVOR"))
        results = [(_verdict_guard("k1"), "KILLED", "d"),
                   (_verdict_guard("k2"), "KILLED", "d"),
                   (_verdict_guard("k3"), "KILLED", "d")]
        verdict = evaluate_results(results, baseline)
        self.assertEqual(verdict["failures"], [])
        self.assertEqual(verdict["notes"], ["new-kill k2"])
        self.assertEqual(verdict["killed"], 3)

    def test_baseline_survivor_still_passes(self):
        baseline = _verdict_baseline(("s1", "SURVIVOR"))
        results = [(_verdict_guard("s1"), "SURVIVED", "d")]
        verdict = evaluate_results(results, baseline)
        self.assertEqual(verdict["failures"], [])
        self.assertEqual(verdict["survived"], 1)

    def test_new_survivor_fails(self):
        verdict = evaluate_results(
            [(_verdict_guard("n1"), "SURVIVED", "d")], {})
        self.assertEqual(len(verdict["failures"]), 1)
        self.assertIn("NEW-SURVIVOR", verdict["failures"][0])

    def test_rewritten_same_head_survivor_fails(self):
        # F1's killing test at gate level: a new survivor that
        # shares a first line with a baseline survivor (but not
        # its span identity) is a stranger, never an heir.
        baseline = _verdict_baseline(("f:assert:aaaa:0", "SURVIVOR"))
        results = [(_verdict_guard("f:assert:bbbb:0"), "SURVIVED", "d")]
        verdict = evaluate_results(results, baseline)
        self.assertEqual(len(verdict["failures"]), 1)
        self.assertIn("NEW-SURVIVOR", verdict["failures"][0])

    def test_baseline_killed_now_survives_fails(self):
        baseline = _verdict_baseline(("r1", "KILLED"))
        results = [(_verdict_guard("r1"), "SURVIVED", "d")]
        verdict = evaluate_results(results, baseline)
        self.assertEqual(len(verdict["failures"]), 1)
        self.assertIn("BASELINE-KILLED-NOW-SURVIVES",
                      verdict["failures"][0])

    def test_lane_survivor_fails_despite_baseline_row(self):
        baseline = _verdict_baseline(("l1", "SURVIVOR"))
        results = [(_verdict_guard("l1", "lane-owned"), "SURVIVED", "d")]
        verdict = evaluate_results(results, baseline)
        self.assertEqual(len(verdict["failures"]), 1)
        self.assertIn("LANE-SURVIVOR", verdict["failures"][0])

    def test_error_cells_fail_and_never_count_as_killed(self):
        baseline = _verdict_baseline(("e1", "KILLED"))
        results = [(_verdict_guard("e1"), "ERROR", "boom"),
                   (_verdict_guard("e2"), "ERROR", "boom")]
        verdict = evaluate_results(results, baseline)
        self.assertEqual(len(verdict["failures"]), 2)
        self.assertEqual(verdict["killed"], 0)
        self.assertEqual(verdict["errors"], 2)

    def test_unknown_status_fails_closed(self):
        baseline = _verdict_baseline(("u1", "SURVIVOR"))
        results = [(_verdict_guard("u1"), "BOGUS", "d")]
        verdict = evaluate_results(results, baseline)
        self.assertEqual(len(verdict["failures"]), 1)
        self.assertIn("BAD-STATUS", verdict["failures"][0])
        self.assertEqual(verdict["killed"], 0)
        self.assertEqual(verdict["survived"], 0)
        with self.assertRaisesRegex(SweepError, "unknown status"):
            baseline_from_results(results)

    def test_gone_guards_note(self):
        baseline = _verdict_baseline(("g1", "KILLED"))
        verdict = evaluate_results([], baseline)
        self.assertEqual(verdict["failures"], [])
        self.assertEqual(verdict["notes"], ["gone-guard g1"])

    def test_report_verdict_returns_gate_rc(self):
        # The verdict path returns 0 on a clean gate and 1 on any
        # failure (a missing return fails test_sweep_gate_is_green
        # after a full sweep; this pins the path in milliseconds).
        guard = _verdict_guard("k1")
        baseline = _verdict_baseline(("k1", "KILLED"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = report_verdict([(guard, "KILLED", "d")],
                                baseline, [guard])
        self.assertEqual(rc, 0)
        self.assertIn("killed 1/1", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = report_verdict([(guard, "SURVIVED", "d")],
                                baseline, [guard])
        self.assertEqual(rc, 1)
        self.assertIn("failures 1", out.getvalue())

    def test_baseline_delta_reports_flips(self):
        old = {"a": {"status": "KILLED"}, "b": {"status": "SURVIVOR"},
               "c": {"status": "KILLED"}}
        new = {"a": {"status": "SURVIVOR"}, "b": {"status": "SURVIVOR"},
               "d": {"status": "KILLED"}}
        lines = baseline_delta(old, new)
        self.assertIn("delta-flip a was-KILLED is-SURVIVOR", lines)
        self.assertIn("delta-gone c was-KILLED", lines)
        self.assertIn("delta-new d is-KILLED", lines)
        self.assertEqual(len(lines), 3)


# Sweep flags keep the direct CLI; anything else (bare, -v, unittest
# selectors) runs the unittest wrapper so the typed runner records the
# sweep as one test with terminal records.
_CLI_FLAGS = ("--workers", "--guard", "--suite", "--list", "--verbose",
              "--write-baseline")

if __name__ == "__main__":
    if any(arg.split("=")[0] in _CLI_FLAGS for arg in sys.argv[1:]):
        sys.exit(main(sys.argv[1:]))
    unittest.main()
