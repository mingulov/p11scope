#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Enumeration of the guards of scripts/check-capture-evidence.py.

Used by the corpus gate (test_guard_sweep_corpus.py), which requires
that the canary corpus reaches every guard or that the guard is pinned
in guard_reachability_registry.py.

Parses the checker with ast, derives the function scope MECHANICALLY
as the call-graph closure from the lane entry points (validate_canary,
validate_induced) plus the functions called by unconditional
module-level statements (import-time derivation) and the
fixture-oracle family by naming convention, then collects EVERY guard
statement (assert, require/uint/guard-helper bare calls, raise) in that
scope — including other lanes' branches of validate_induced. There is
no hand-named function list and no silent exemption: a validator the
entries can reach is collected, whatever its name.

Self-checks: call edges include higher-order references (a bare
module-function Name in value position, e.g. map(f, ...), counts as an
edge); any dynamic dispatch the edges cannot resolve
(getattr/eval/exec/__import__/globals/locals/vars) fails closed naming
it.
"""

import ast
import hashlib
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "check-capture-evidence.py"
FIXTURE = ROOT / "crates" / "discover" / "tests" / "fixture" / "version_matrix.c"
TESTFILE = ROOT / "tests" / "python" / "test_canary_evidence.py"


# Lane entry points whose call-graph closure is enumerated. Nested
# helpers defined inside enumerated functions are descended into, and
# bare calls to those nested names count as guards.
ENTRY_POINTS = ("validate_canary", "validate_induced")


# Fixture-drift oracle family (self-test-time oracles over fixed inputs,
# killed by committed drift rows): roots of their own by naming convention,
# since the entries never call them. The convention is load-bearing.
ORACLE_PREFIXES = ("matrix_fixture_", "fixture_bytes_")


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


class GuardError(Exception):
    """The enumeration itself is broken."""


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
# guards inside their own bodies, which are collected when in scope.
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
                    raise GuardError(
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
    # compounds like `for x in y: require(z)` would corrupt the instrumented copy).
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
            raise GuardError(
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
    """Any dynamic dispatch inside the enumerated scope fails naming it."""
    for name in sorted(scope):
        for node in ast.walk(funcs[name]):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in DYNAMIC_DISPATCH:
                    raise GuardError(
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
    everything else.
    Returns the scope."""
    for name in ENTRY_POINTS:
        if name not in funcs:
            raise GuardError(f"entry point {name} is gone")
    family = {n for n in funcs if n.startswith(ORACLE_PREFIXES)}
    if not family:
        raise GuardError("fixture-oracle family is empty")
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
    return seen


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
    or any move between items makes a NEW guard; edits elsewhere
    (even ones shifting line numbers) keep every guard's identity,
    since it never depends on position. Byte-identical twins in one
    item still share a hash and disambiguate by source-order
    occurrence: inserting a new identical twin shifts later
    occurrences. Same-item branch movement (between same-indent
    sibling branches) is likewise occurrence-keyed, not hashed."""
    digest = hashlib.sha1()
    for part in (source_name, "\x00", func, "\x00", kind, "\x00"):
        digest.update(part.encode("utf-8"))
    digest.update(span_bytes)
    return digest.hexdigest()[:12]


def enumerate_guards(source, source_name=CHECKER_REL):
    """Every guard in the closure scope, with stable IDs.

    Returns the guards, each (func, lineno, end, kind, guard_id);
    func is the dotted nested qualname from the parser (outer.inner
    for a guard in a nested def, else the outer name). Fails closed
    on dynamic dispatch. source_name is the logical file identity
    salted into every guard hash (synthetic sources pass their own
    name; staged checker copies keep CHECKER_REL)."""
    tree = ast.parse(source)
    source_lines = source.splitlines(keepends=True)
    funcs = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            funcs[node.name] = node
    scope = closure_scope(tree, funcs)
    fail_closed_dynamic(funcs, scope)
    guards = []
    for name in [n for n in funcs if n in scope]:
        for lineno, end, kind, item in collect_guards(funcs[name]):
            guards.append([item, lineno, end, kind, None])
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
        guard[4] = f"{func}:{kind}:{span}:{occurrence}"
    ids = [guard[4] for guard in guards]
    if len(set(ids)) != len(ids):
        raise GuardError("duplicate guard IDs enumerated")
    return [tuple(guard) for guard in guards]


def stage_layout(checker_text, base):
    work = Path(tempfile.mkdtemp(prefix="guard-corpus-", dir=str(base)))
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
        # corpus gate changes checker text only, never this reader.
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
        # Setup happens before the caller owns the directory: a failure
        # here must still not leak scratch, and stays loud (re-raised).
        shutil.rmtree(work, ignore_errors=True)
        raise
    return work
