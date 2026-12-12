#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Unit probe for `_check_row_enclosing` with synthetic facts.

No extraction, no tree reads: builds fact dicts by hand and fails
unless each L1 guard branch behaves (RED branches must fail with
their marker, green branches must stay silent). The twin-tolerance
case pins a deliberate design point: same-path twins in disjoint
spans (trait impls sharing a method name, `#[cfg]` pairs) are
disambiguated by span, so L1 stays a span *search* and never
calls the path resolver.
"""
import importlib.util
import os
import sys

CASES = [
    # (name, defs, line, sym, want_fails, marker, path)
    ("match-fn green",
     [{"name": "foo", "kind": "fn", "path": ["foo"],
       "span": {"start_line": 10, "end_line": 20},
       "keyword_line": 10}],
     15, "foo", 0, "", "f.rs"),
    ("divergent tail RED",
     [{"name": "foo", "kind": "fn", "path": ["foo"],
       "span": {"start_line": 10, "end_line": 20},
       "keyword_line": 10}],
     15, "bar", 1, "disagrees", "f.rs"),
    ("unenclosed non-top RED",
     [{"name": "foo", "kind": "fn", "path": ["foo"],
       "span": {"start_line": 10, "end_line": 20},
       "keyword_line": 10}],
     30, "foo", 1, "no enclosing item", "f.rs"),
    ("unenclosed top green",
     [{"name": "foo", "kind": "fn", "path": ["foo"],
       "span": {"start_line": 10, "end_line": 20},
       "keyword_line": 10}],
     30, "<top>", 0, "", "f.rs"),
    ("non-fn top green",
     [{"name": "MAX", "kind": "const", "path": ["MAX"],
       "span": {"start_line": 5, "end_line": 5},
       "keyword_line": 5}],
     5, "<top>", 0, "", "f.rs"),
    ("non-fn tail RED",
     [{"name": "MAX", "kind": "const", "path": ["MAX"],
       "span": {"start_line": 5, "end_line": 5},
       "keyword_line": 5}],
     5, "MAX", 1, "not a fn", "f.rs"),
    ("twin same-span RED",
     [{"name": "m", "kind": "fn", "path": ["T", "m"],
       "span": {"start_line": 10, "end_line": 20},
       "keyword_line": 10},
      {"name": "m", "kind": "fn", "path": ["T", "m"],
       "span": {"start_line": 10, "end_line": 20},
       "keyword_line": 10}],
     15, "m", 1, "ambiguous", "f.rs"),
    ("twin disjoint-span green",
     [{"name": "m", "kind": "fn", "path": ["T", "m"],
       "span": {"start_line": 10, "end_line": 20},
       "keyword_line": 10},
      {"name": "m", "kind": "fn", "path": ["T", "m"],
       "span": {"start_line": 30, "end_line": 40},
       "keyword_line": 30}],
     15, "m", 0, "", "f.rs"),
    ("nested inner-tail green",
     [{"name": "outer", "kind": "fn", "path": ["outer"],
       "span": {"start_line": 10, "end_line": 30},
       "keyword_line": 10},
      {"name": "inner", "kind": "fn", "path": ["outer", "inner"],
       "span": {"start_line": 15, "end_line": 20},
       "keyword_line": 15}],
     17, "inner", 0, "", "f.rs"),
    ("nested outer-tail RED",
     [{"name": "outer", "kind": "fn", "path": ["outer"],
       "span": {"start_line": 10, "end_line": 30},
       "keyword_line": 10},
      {"name": "inner", "kind": "fn", "path": ["outer", "inner"],
       "span": {"start_line": 15, "end_line": 20},
       "keyword_line": 15}],
     17, "outer", 1, "disagrees", "f.rs"),
    ("unknown file green",
     [{"name": "foo", "kind": "fn", "path": ["foo"],
       "span": {"start_line": 10, "end_line": 20},
       "keyword_line": 10}],
     15, "foo", 0, "", "zz.rs"),
]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        "cc_probe", os.path.join(here, "check-callers.py"))
    if spec is None or spec.loader is None:
        print("PROBE-FAIL: cannot load check-callers.py")
        return 1
    cc = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(cc)
    except Exception as exc:  # noqa: BLE001 - fail closed, report
        print(f"PROBE-FAIL: importing check-callers.py raised "
              f"{type(exc).__name__}: {exc}")
        return 1
    probe = getattr(cc, "_check_row_enclosing", None)
    if not callable(probe):
        print("PROBE-FAIL: _check_row_enclosing is not importable "
              "(nested inside main?)")
        return 1
    fails = 0
    for name, defs, lno, sym, want, marker, path in CASES:
        facts = {"f.rs": {"path": "f.rs", "defs": defs}}
        seen = []
        try:
            probe(facts, seen.append, path, lno, sym, 999)
        except Exception as exc:  # noqa: BLE001 - fail closed
            print(f"PROBE-FAIL: case {name!r} raised "
                  f"{type(exc).__name__}: {exc}")
            return 1
        ok = len(seen) == want and (not marker or any(
            marker in msg for msg in seen))
        if not ok:
            print(f"PROBE-FAIL: case {name!r}: want {want} fail(s) "
                  f"with {marker!r}, got {seen!r}")
            fails += 1
    if fails:
        return 1
    print(f"PROBE-OK: {len(CASES)}/{len(CASES)} L1 branches behave")
    return 0


if __name__ == "__main__":
    sys.exit(main())
