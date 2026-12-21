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
list. Inline modules add their path segments the way rustc does
(a `#[path]` or plain child of inline `mod cases { .. }` in
`src/foo.rs` lives under `src/foo/cases/`), and a `#[cfg(test)]`
gate on an enclosing inline module gates its children; a
non-inline `#[path]` child stays parent-relative. Method limits
(review on change): single-line `mod x;` declarations only,
`cfg(any(test, ...))` counts as production.
"""

import argparse
import posixpath
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCOPE = ("src", "tests", "crates/discover", "crates/manifest", "crates/shared/scopekit-uprobe-multi")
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
INLINE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(\{|;)|\{|\}"
)


def strip_code(text):
    """Blank comments and string/char literals, keeping offsets and newlines."""
    out = list(text)
    n = len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            blank(i, n if j < 0 else j)
            i = n if j < 0 else j
        elif c == "/" and nxt == "*":
            depth = 1
            j = i + 2
            while j < n and depth:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c == "r" and nxt in "#\"":
            m = re.match(r'r#*"', text[i:])
            if m:
                close = '"' + "#" * (len(m.group(0)) - 2)
                j = text.find(close, i + len(m.group(0)))
                j = n if j < 0 else j + len(close)
                blank(i, j)
                i = j
            else:
                i += 1
        elif c == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            blank(i, j)
            i = j
        elif c == "'":
            m = re.match(r"'(?:\\.|[^'\\])'", text[i:])
            if m:
                blank(i, i + len(m.group(0)))
                i += len(m.group(0))
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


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

    def resolve(declarer, name, path_attr, inline=()):
        """Where `mod name;` in `declarer` lives, rustc-style.

        `inline` is the enclosing inline-module path. A `#[path]`
        child of an inline module resolves under
        `<dir>/<stem>/<inline...>/` (the legacy parent-relative
        file is a shadow rustc never selects); a non-inline
        `#[path]` child resolves relative to the declaring file's
        directory. Plain children of inline modules resolve under
        the same nested directory.
        """
        directory = posixpath.dirname(declarer)
        stem = posixpath.basename(declarer)
        stem_dir = [] if stem in ("mod.rs", "lib.rs", "main.rs") else [stem[:-3]]
        if path_attr:
            if inline:
                base = posixpath.join(directory, *stem_dir, *inline)
                candidates = [posixpath.normpath(posixpath.join(base, path_attr))]
            else:
                candidates = [posixpath.normpath(posixpath.join(directory, path_attr))]
        elif inline:
            base = posixpath.join(directory, *stem_dir, *inline)
            candidates = [f"{base}/{name}.rs", f"{base}/{name}/mod.rs"]
        elif stem in ("mod.rs", "lib.rs", "main.rs") or "/" not in declarer:
            candidates = [f"{directory}/{name}.rs", f"{directory}/{name}/mod.rs"]
        else:
            candidates = [
                f"{directory}/{stem[:-3]}/{name}.rs",
                f"{directory}/{stem[:-3]}/{name}/mod.rs",
            ]
        return [c for c in candidates if c in inscope_set and show(c) is not None]

    def gated_mods(path):
        """`(name, path_attr, test_only, inline)` for file mods in `path`.

        `inline` names the enclosing inline modules; `test_only`
        includes a `#[cfg(test)]` gate on any enclosing inline
        module, not only an attribute on the declaration itself.
        Brace/inline tracking runs on code-stripped text (comments
        and literals blanked), mirroring `inline_mods_at` in
        `scripts/check-ignored-tests.py`.
        """
        text = show(path)
        if text is None:
            return
        stripped_lines = strip_code(text).split("\n")
        pending_test, pending_path = False, None
        stack = []  # (name, depth before its opening brace, gated)
        depth = 0
        for orig_line, line in zip(text.split("\n"), stripped_lines):
            if ATTR_RE.match(orig_line):
                if CFG_TEST_RE.search(orig_line) or CFG_ALL_TEST_RE.search(orig_line):
                    pending_test = True
                match = PATH_ATTR_RE.search(orig_line)
                if match:
                    pending_path = match.group(1)
                continue
            tokens = list(INLINE_TOKEN_RE.finditer(line))
            if not tokens:
                if not line.strip():
                    continue
                pending_test, pending_path = False, None
                continue
            for tok in tokens:
                if tok.group(1) is not None and tok.group(2) == "{":
                    gated = pending_test or (stack[-1][2] if stack else False)
                    stack.append((tok.group(1), depth, gated))
                    depth += 1
                    pending_test, pending_path = False, None
                elif tok.group(1) is not None:
                    gated = pending_test or (stack[-1][2] if stack else False)
                    yield (
                        tok.group(1),
                        pending_path,
                        gated,
                        tuple(entry[0] for entry in stack),
                    )
                    pending_test, pending_path = False, None
                elif tok.group(0) == "{":
                    depth += 1
                    pending_test, pending_path = False, None
                else:
                    depth -= 1
                    while stack and stack[-1][1] >= depth:
                        stack.pop()
                    pending_test, pending_path = False, None

    # Every declaration: target -> {(declarer, test_gated)}.
    declarers: dict = {}
    for path in inscope:
        for name, path_attr, gated, inline in gated_mods(path):
            for found in resolve(path, name, path_attr, inline):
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
