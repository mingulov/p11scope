#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Totality self-check: every row resolution in `check-callers.py`
goes through the ONE exact function.

Parses the checker with `ast` (comments and strings cannot spoof
it) and fails unless exactly one resolver is defined and every
resolver call site targets it. A removed call site also fails:
fewer than MIN_SITES means a layer lost its resolve call, which
is a bypass even when the remaining calls are conforming. New
legitimate call sites pass silently (the set still holds) but must
be added to the matcher site table in the lane report.

Row line-to-item lookup (`_check_row_enclosing`) and the test
file search are documented *searches*, not resolutions: they call
no `resolve_*` function, so this check neither requires nor
forbids them; their guards and killing tests live in the site
table alongside.
"""
import ast
import os
import sys

ONE = "resolve_item_identity"
# L3-test, L3-o, L3-n, §3f-old, §3f-copy, §3g (one site each).
MIN_SITES = 6


def main(argv):
    if len(argv) > 1:
        path = argv[1]
    else:
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(here, "check-callers.py")
    try:
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
    except (OSError, SyntaxError, ValueError) as exc:
        print(f"TOTALITY-FAIL: cannot parse {path}: {exc}")
        return 1
    defined = set()
    calls = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and node.name.startswith("resolve_"):
            defined.add(node.name)
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                name = func.id
            elif isinstance(func, ast.Attribute):
                name = func.attr
            else:
                name = None
            if name is not None and name.startswith("resolve_"):
                calls.append((name, node.lineno))
    if defined != {ONE}:
        print(f"TOTALITY-FAIL: resolvers defined: {sorted(defined)}, "
              f"want exactly [{ONE}]")
        return 1
    called = sorted({name for name, _ in calls})
    if called != [ONE]:
        print(f"TOTALITY-FAIL: resolver call sites target {called}, "
              f"want exactly [{ONE}]")
        return 1
    if len(calls) < MIN_SITES:
        print(f"TOTALITY-FAIL: {len(calls)} call sites, want >= "
              f"{MIN_SITES} (a layer lost its resolve call?)")
        return 1
    lines = sorted(lno for _, lno in calls)
    print(f"TOTALITY-OK: one resolver ({ONE}), {len(calls)} call "
          f"sites (lines {lines})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
