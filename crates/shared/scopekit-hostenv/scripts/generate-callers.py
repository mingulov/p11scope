# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Regenerate the generated CALLERS.md table for scopekit-hostenv.

Writes the mechanical rows (site, call text, battery labels, class)
from the shared scanner in `scripts/callers_scan.py` between the
`generated:begin/end` markers in CALLERS.md, sorted by (path, line).
Everything outside the markers is prose and is preserved byte for
byte. The trailing Notes column is hand-written prose the gate does
not parse; regeneration carries it forward:

1. by exact site (`path:line`) from the previous generated table, or
   from a legacy hand-written inventory row citing that site;
2. else by (path, call text) - a site whose line moved keeps its
   note when the call text still matches;
3. else by enclosing function - a legacy definition-line anchor
   (a `fn` signature line with no battery token) attaches its note
   to the first still-noteless hit in the same function.

`--check` prints the committed-vs-regenerated diff and exits 1 on
any drift without writing (the same equality `check-callers.py`
enforces).

Usage: generate-callers.py [--check] [REPO_ROOT]   (default root: git toplevel)
"""
import importlib.util
import os
import re
import subprocess
import sys

LANE_DIR = "crates/shared/scopekit-hostenv"
CALLERS = f"{LANE_DIR}/CALLERS.md"
INVENTORY_SECTIONS = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}


def _load_scan():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "callers_scan.py")
    spec = importlib.util.spec_from_file_location("callers_scan", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_scan = _load_scan()


def _legacy_notes(root, text):
    """Notes from a legacy hand-written inventory (sections 1-11).

    Returns (by_site, anchors): by_site maps (path, line) to the
    row's disposition cell text (first row wins); anchors lists
    (path, line, disposition) per cited line anchor in row order,
    for the call-text and enclosing-function fallbacks. Bare path
    blanket rows carry no per-line note and are skipped.
    """
    by_site, anchors = {}, []
    lines_cache = {}

    def source_line(path, lno):
        if path not in lines_cache:
            try:
                with open(os.path.join(root, path), encoding="utf-8",
                          errors="replace") as fh:
                    lines_cache[path] = fh.read().split("\n")
            except OSError:
                lines_cache[path] = []
        ls = lines_cache[path]
        return ls[lno - 1] if 1 <= lno <= len(ls) else ""

    section = 0
    for line in text.split("\n"):
        msect = re.match(r"## (\d+)\.", line)
        if msect:
            section = int(msect.group(1))
            continue
        if section not in INVENTORY_SECTIONS or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or cells[0].lower() == "site" or set(cells[0]) <= set("-: "):
            continue
        disp = cells[-1]
        found = re.findall(r"`([^`]+)`", cells[0])
        for mark in found:
            m = re.match(r"^((?:src|crates|tests)/[^*?\s]+\.rs):(\d+)$", mark)
            if not m:
                continue
            key = (m.group(1), int(m.group(2)))
            anchors.append((key[0], key[1], disp, _scan.canonical_call(source_line(*key))))
            by_site.setdefault(key, disp)
    return by_site, anchors


def _carry_notes(root, text, hits):
    """Assign each hit a Notes string from the committed file."""
    rows, _errors = _scan.parse_generated(text)
    notes = [""] * len(hits)
    hit_index = {(p, l): i for i, (p, l, _c, _la, _k) in enumerate(hits)}
    if _scan.GENERATED_BEGIN in text:
        # A generated table already exists (or legitimately has no
        # markers and no hits): carry by exact site, then call text.
        # Exact-site notes carry verbatim; only rows whose site is
        # no longer a hit enter the call-text fallback, each note
        # consumed once - otherwise a note would duplicate onto a
        # second same-text line and regeneration would not settle.
        by_text = {}
        for r in rows:
            i = hit_index.get((r["path"], r["line"]))
            if i is not None:
                if not notes[i]:
                    notes[i] = r["notes"]
            elif r["notes"]:
                by_text.setdefault((r["path"], r["call"]), []).append(r["notes"])
        for i, (p, _l, call, _la, _k) in enumerate(hits):
            if notes[i]:
                continue
            bucket = by_text.get((p, call))
            if bucket:
                notes[i] = bucket.pop(0)
        return notes
    # First transition from the legacy hand-written inventory.
    by_site, anchors = _legacy_notes(root, text)
    for key, disp in by_site.items():
        i = hit_index.get(key)
        if i is not None and not notes[i]:
            notes[i] = disp
    by_text = {}
    for _p, _l, disp, call in anchors:
        if (_p, _l) not in hit_index:
            by_text.setdefault((_p, call), []).append(disp)
    for i, (p, _l, call, _la, _k) in enumerate(hits):
        if notes[i]:
            continue
        bucket = by_text.get((p, call))
        if bucket:
            notes[i] = bucket.pop(0)
    # Enclosing-function fallback for definition-line anchors whose
    # own line carries no battery token.
    models = {}

    def model(path):
        if path not in models:
            models[path] = _scan.FileModel(root, path)
        return models[path]

    for apath, aline, disp, _call in anchors:
        if (apath, aline) in hit_index:
            continue  # a live hit: its note deployed by exact site
        try:
            fn = model(apath).enclosing_fn(aline)
        except OSError:
            continue
        if fn.startswith("<top>"):
            continue
        for j, (p, l, _c, _la, _k) in enumerate(hits):
            if p != apath or notes[j]:
                continue
            try:
                if model(p).enclosing_fn(l) == fn:
                    notes[j] = disp
                    break
            except OSError:
                continue
    return notes


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    check_only = len(args) != len(sys.argv[1:])
    root = args[0] if args else subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
    ).stdout.strip()
    callers_path = os.path.join(root, CALLERS)
    try:
        text = open(callers_path).read()
    except OSError:
        print(f"FATAL: cannot read {CALLERS}")
        return 2
    rows, parse_errors = _scan.parse_generated(text)
    # An empty marker pair (the pre-first-generation wrapper) parses
    # as the one benign error; anything else over a present region
    # refuses regeneration rather than overwriting a broken table.
    parse_errors = [e for e in parse_errors
                    if e != "generated region is empty (no table header)"]
    if parse_errors and (rows or _scan.GENERATED_BEGIN in text
                         or _scan.GENERATED_END in text):
        for err in parse_errors:
            print(f"  - {err}")
        print("FAIL: committed generated region does not parse; "
              "refusing to regenerate over it")
        return 1

    # A degraded scan (grep failure, bad pattern) refuses outright:
    # regenerating from a truncated hit list would write the
    # truncation as the new table.
    try:
        hits = _scan.scan(root)
    except Exception as exc:
        print(f"FAIL: scan refused: {exc}; refusing to regenerate "
              f"over a degraded scan")
        return 1
    if check_only:
        equal, diff = _scan.table_drift(rows, hits)
        prod = sum(1 for h in hits if h[4] == "prod")
        print(f"generated rows: {len(rows)} committed, {len(hits)} regenerated "
              f"({prod} production, {len(hits) - prod} test)")
        if not equal:
            print("FAIL: generated CALLERS table drift:")
            print("\n".join(diff[:160]))
            return 1
        print("OK: generated CALLERS table matches the scanner")
        return 0

    notes = _carry_notes(root, text, hits)
    with_notes = [(p, l, c, labels, k, notes[i])
                  for i, (p, l, c, labels, k) in enumerate(hits)]
    new_text = _scan.replace_region(
        text, _scan.generated_region_lines(with_notes))
    if new_text == text:
        print(f"generated rows: {len(hits)} (already up to date)")
        return 0
    with open(callers_path, "w") as fh:
        fh.write(new_text)
    carried = sum(1 for n in notes if n)
    print(f"generated rows: {len(hits)} regenerated "
          f"({carried} carry a Notes entry, {len(hits) - carried} without)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
