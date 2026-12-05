#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""List test-only files matching no test-paths pattern, at a base.

Usage:
  python3 -I scripts/dev/enumerate-test-paths.py --base <sha>

Prints the exact file section of `architecture/test-paths.txt`: every
in-scope file that is test-only (test targets and their modules,
`#[cfg(test)]` and `#[cfg(all(test, ...))]` module trees) but matches
none of the glob patterns. The integrator re-runs this when a
test-only file splits or a new one lands; chain lanes never edit the
list. Method limits (review on change): single-line `mod x;`
declarations only, `cfg(any(test, ...))` counts as production.
"""

import argparse
import posixpath
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCOPE = ("src", "tests", "crates/discover", "crates/manifest", "crates/bpf-multi")
PATTERNS = (
    "**/tests.rs",
    "**/tests/**",
    "**/*_tests.rs",
    "**/*_tests/**",
    "**/*_cells.rs",
    "**/*_cells/**",
    # NOTE: no src/test_support/** pattern: mod.rs and typed_failure.rs
    # ship in the library, so only the cfg-gated children enumerate.
)
MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;\s*(?://.*)?$")
ATTR_RE = re.compile(r"^\s*#\[.*\]\s*(?://.*)?$")
CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")
CFG_ALL_TEST_RE = re.compile(r"#\[\s*cfg\s*\(\s*all\s*\(\s*test\s*[),]")
PATH_ATTR_RE = re.compile(r'#\[\s*path\s*=\s*"([^"]+)"\s*\]')


def _git(args):
    result = subprocess.run(
        ["git", "-C", str(ROOT), *args],
        capture_output=True, text=True, timeout=300,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr[:300]}")
    return result.stdout


def _segment_match(pattern, text):
    """One segment: `*` runs match any text, other bytes exactly
    (two-pointer with backtracking, mirroring the Rust matcher)."""
    pattern_index = text_index = 0
    star = None
    mark = 0
    while text_index < len(text):
        if pattern_index < len(pattern) and pattern[pattern_index] == text[text_index]:
            pattern_index += 1
            text_index += 1
        elif pattern_index < len(pattern) and pattern[pattern_index] == "*":
            star = pattern_index
            pattern_index += 1
            mark = text_index
        elif star is not None:
            pattern_index = star + 1
            mark += 1
            text_index = mark
        else:
            return False
    while pattern_index < len(pattern) and pattern[pattern_index] == "*":
        pattern_index += 1
    return pattern_index == len(pattern)


def _glob_match(pattern, path):
    """Segment-wise glob: `*` spans part of one segment, `**` spans
    whole segments (zero or more). Mirrors the Rust matcher."""
    segments = pattern.split("/")
    parts = path.split("/")

    def rec(pattern_index, part_index):
        if pattern_index == len(segments):
            return part_index == len(parts)
        if segments[pattern_index] == "**":
            return any(
                rec(pattern_index + 1, skip)
                for skip in range(part_index, len(parts) + 1)
            )
        if part_index >= len(parts):
            return False
        return _segment_match(
            segments[pattern_index], parts[part_index]
        ) and rec(pattern_index + 1, part_index + 1)

    return rec(0, 0)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    args = parser.parse_args(argv)
    base = args.base

    inscope = [
        line.strip()
        for line in _git(["ls-tree", "-r", "--name-only", base, "--", *SCOPE]).splitlines()
        if line.strip().endswith(".rs")
    ] + ["build.rs"]
    inscope_set = set(inscope)
    show_cache = {}

    def show(path):
        if path not in show_cache:
            result = subprocess.run(
                ["git", "-C", str(ROOT), "show", f"{base}:{path}"],
                capture_output=True, text=True, timeout=120,
            )
            show_cache[path] = result.stdout if result.returncode == 0 else None
        return show_cache[path]

    def resolve(declarer, name, path_attr):
        directory = posixpath.dirname(declarer)
        stem = posixpath.basename(declarer)
        if path_attr:
            candidates = [posixpath.normpath(posixpath.join(directory, path_attr))]
        elif stem in ("mod.rs", "lib.rs", "main.rs") or "/" not in declarer:
            candidates = [f"{directory}/{name}.rs", f"{directory}/{name}/mod.rs"]
        else:
            candidates = [
                f"{directory}/{stem[:-3]}/{name}.rs",
                f"{directory}/{stem[:-3]}/{name}/mod.rs",
            ]
        return [c for c in candidates if c in inscope_set and show(c) is not None]

    def gated_mods(path):
        """`(name, path_attr, test_only)` for file-backed mods in `path`."""
        text = show(path)
        if text is None:
            return
        pending_test, pending_path = False, None
        for line in text.split("\n"):
            if ATTR_RE.match(line):
                if CFG_TEST_RE.search(line) or CFG_ALL_TEST_RE.search(line):
                    pending_test = True
                match = PATH_ATTR_RE.search(line)
                if match:
                    pending_path = match.group(1)
                continue
            stripped = line.strip()
            if not stripped or stripped.startswith("//"):
                continue
            match = MOD_RE.match(line)
            if match:
                yield match.group(1), pending_path, pending_test
            pending_test, pending_path = False, None

    # Every declaration: target -> {(declarer, test_gated)}.
    declarers: dict = {}
    for path in inscope:
        for name, path_attr, gated in gated_mods(path):
            for found in resolve(path, name, path_attr):
                declarers.setdefault(found, set()).add((path, gated))
    # Test-only fixpoint: pattern files and tests/ roots hold by
    # construction; anything else joins only when every declaration
    # of it is test-gated or sits in a test-only file.
    testonly = set()
    for path in inscope:
        if any(_glob_match(pattern, path) for pattern in PATTERNS):
            testonly.add(path)
        if path.startswith("tests/") or "/tests/" in path:
            testonly.add(path)
    for path in sorted(testonly):
        for declarer, gated in declarers.get(path, set()):
            if not gated and declarer not in testonly:
                print(
                    f"warning: {path} looks test-only but {declarer} "
                    "declares it outside tests (review)",
                    file=sys.stderr,
                )
    changed = True
    while changed:
        changed = False
        for path, sources in declarers.items():
            if path in testonly or not sources:
                continue
            if all(gated or declarer in testonly for declarer, gated in sources):
                testonly.add(path)
                changed = True
    for path in sorted(testonly):
        if not any(_glob_match(pattern, path) for pattern in PATTERNS):
            print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
