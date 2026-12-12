#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Totality self-check: every row resolution in `check-callers.py`
goes through the ONE exact matcher.

Matchers are detected STRUCTURALLY, not by name: a def with
at least two named parameters whose body enumerates a file's
def list and, INSIDE that enumeration's filter, compares a
def's full path against segments is a matcher, whatever it is
called. A matcher whose path comparison slices the path (any
subscript, e.g. a `[-len(segs):]` suffix match or a `[-1]`
tail match) is a SUFFIX matcher and always fails; the surviving
matcher must be EXACT and unique, and every row-resolution call
site must target it.

Span/line searches (`_check_row_enclosing`, whose defs filter
compares `start_line <= lno <= end_line` and which only reads
one selected def's path tail afterwards) and name-census loops
(which filter on `kind`/`name`) compare no path inside their
defs filter, so they are documented *searches*, not matchers:
this check neither requires nor forbids them. Their guards and
killing tests live in the site table alongside.

A removed call site also fails: anything but SITES call sites
means a layer lost its resolve call (or dead padding was added),
which is a bypass even when the remaining calls are conforming.
New legitimate call sites must update SITES and the matcher site
table in the lane report together.
"""
import ast
import os
import sys

# L3-test, L3-o, L3-n, §3f-old, §3f-copy, §3g (one site each).
# Frozen count: padding and deletion mutants kill any deviation.
SITES = 6


def _named_params(node):
    args = node.args
    return (len(args.posonlyargs) + len(args.args)
            + len(args.kwonlyargs))


def _is_get_call(node, key):
    return (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == key)


def _is_key_access(node, key):
    if _is_get_call(node, key):
        return True
    return (isinstance(node, ast.Subscript)
            and isinstance(node.slice, ast.Constant)
            and node.slice.value == key)


def _iter_defs(node):
    """True when NODE enumerates some file's def list."""
    for sub in ast.walk(node):
        if _is_key_access(sub, "defs"):
            return True
    return False


def _target_names(target):
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        out = set()
        for elt in target.elts:
            out |= _target_names(elt)
        return out
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return set()


def _path_names(defn):
    """Names assigned from a def's `path` value (transitively)."""
    names = set()
    assigns = []
    for node in _walk_pruned(defn):
        if isinstance(node, ast.Assign):
            assigns.append((node.targets, node.value))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            assigns.append(([node.target], node.value))
        elif isinstance(node, ast.NamedExpr):
            assigns.append(([node.target], node.value))
    for _ in range(3):
        grown = False
        for targets, value in assigns:
            hit = False
            for sub in ast.walk(value):
                if _is_key_access(sub, "path"):
                    hit = True
                    break
                if isinstance(sub, ast.Name) and sub.id in names:
                    hit = True
                    break
            if hit:
                for target in targets:
                    for name in _target_names(target):
                        if name not in names:
                            names.add(name)
                            grown = True
        if not grown:
            break
    return names


def _involves_path(side, path_names):
    for sub in ast.walk(side):
        if _is_key_access(sub, "path"):
            return True
        if isinstance(sub, ast.Name) and sub.id in path_names:
            return True
    return False


def _has_subscript(node):
    return any(isinstance(sub, ast.Subscript) for sub in ast.walk(node))


def _walk_pruned(node):
    """Yield nodes under NODE without entering nested scopes."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef,
                            ast.Lambda)):
            continue
        yield cur
        stack.extend(ast.iter_child_nodes(cur))


def _filter_compares(node, path_names):
    """Path-involving ==/!= compares at/under NODE (nested defs pruned)."""
    out = []
    stack = [node]
    stack.extend(_walk_pruned(node))
    for sub in stack:
        if not isinstance(sub, ast.Compare):
            continue
        if not any(isinstance(op, (ast.Eq, ast.NotEq))
                   for op in sub.ops):
            continue
        sides = [sub.left] + list(sub.comparators)
        if any(_involves_path(s, path_names) for s in sides):
            out.append(sub)
    return out


def _is_matcher(node):
    if _named_params(node) < 2:
        return None
    path_names = _path_names(node)
    evidence = []
    for child in _walk_pruned(node):
        if isinstance(child, ast.comprehension):
            if _iter_defs(child.iter):
                for cond in child.ifs:
                    evidence += _filter_compares(cond, path_names)
        elif isinstance(child, (ast.For, ast.AsyncFor)):
            if _iter_defs(child.iter):
                for stmt in child.body:
                    evidence += _filter_compares(stmt, path_names)
    if not evidence:
        return None
    if any(_has_subscript(found) for found in evidence):
        return "SUFFIX"
    return "EXACT"


def _call_target(node):
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def main(argv):
    if len(argv) > 1:
        path = argv[1]
    else:
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(here, "check-callers.py")
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, ValueError) as exc:
        print(f"TOTALITY-FAIL: cannot read {path}: {exc}")
        return 1
    try:
        tree = ast.parse(text, filename=path)
    except (SyntaxError, ValueError) as exc:
        print(f"TOTALITY-FAIL: cannot parse {path}: {exc}")
        return 1
    matchers = []  # (name, lineno, EXACT/SUFFIX)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        shape = _is_matcher(node)
        if shape is not None:
            matchers.append((node.name, node.lineno, shape))
    exact = [(n, l) for (n, l, s) in matchers if s == "EXACT"]
    if len(exact) != 1 or len(matchers) != 1:
        desc = ", ".join(f"{n}@{l}={s}" for (n, l, s) in matchers)
        print(f"TOTALITY-FAIL: matcher-shaped defs: [{desc}], "
              f"want exactly one EXACT matcher")
        return 1
    one, _ = exact[0]
    calls = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_target(node) == one:
            calls.append(node.lineno)
    if len(calls) != SITES:
        print(f"TOTALITY-FAIL: {len(calls)} call sites to {one}, "
              f"want exactly {SITES} (a layer lost its resolve "
              f"call, or dead padding was added?)")
        return 1
    print(f"TOTALITY-OK: one exact matcher ({one}), {len(calls)} "
          f"call sites (lines {sorted(calls)})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
