#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Caller-anchor checker: every CALLERS.md row names the file holding its item.

Reads anchors.tsv (kind, ref, file, item, note) and verifies each anchor
against a worktree: `def` anchors need a `fn|struct|enum|const|static|
trait|type|mod|union` definition of the item in the named file;
`text` anchors need the literal in code (comments stripped);
`verbatim` anchors need the crate item's span to token-equal the
upstream span modulo `#[cfg(feature = "identify")]` lines.

On a miss the checker enumerates the named file's split-module family
via scripts/lib/splitsources.py (header graph, never a root-file list)
and reports the true holder, so a stale root pin fails naming the
child that took the item.

Usage:
  check_anchors.py --check <repo-root> [anchors.tsv]
  check_anchors.py --self-test <repo-root>   # plants one mis-anchor
      # per row and fails unless every plant is caught (red proof)
"""
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CRATE = HERE.parent
ANCHORS = CRATE / "anchors.tsv"
CALLERS = CRATE / "CALLERS.md"

DEF_KEYWORDS = r"fn|struct|enum|const|static|trait|type|mod|union"
CFG_DROPPED = '#[cfg(feature = "identify")]'


def strip_comments(text):
    out = []
    for line in text.splitlines():
        cut = None
        i = 0
        while True:
            i = line.find("//", i)
            if i < 0:
                break
            if i == 0 or line[i - 1] != ":":
                cut = i
                break
            i += 2
        if cut is not None:
            line = line[:cut]
        out.append(line)
    text = "\n".join(out)
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def def_found(code, item):
    pattern = re.compile(
        r"(?:^|[^\w:])(?:pub(?:\([^)]*\))?\s+)?(?:%s)\s+%s\b"
        % (DEF_KEYWORDS, re.escape(item))
    )
    return pattern.search(code) is not None


def extract_span(text, needle):
    """The balanced-brace (or `;`-terminated) span at `needle`, with its
    leading doc/attribute lines. Returns None when absent."""
    if needle[:1].isalnum() or needle[:1] == "_":
        match = re.search(r"\b%s\b" % re.escape(needle), text)
        at = match.start() if match else -1
    else:
        at = text.find(needle)
    if at < 0:
        return None
    start = text.rfind("\n", 0, at) + 1
    while start > 0:
        prev_end = start - 1
        prev_start = text.rfind("\n", 0, prev_end) + 1
        prev = text[prev_start:prev_end].strip()
        if prev.startswith("#[") or prev.startswith("///") or prev.startswith("//!"):
            start = prev_start
            continue
        break
    brace = text.find("{", at)
    semi = text.find(";", at)
    if brace < 0 or (semi >= 0 and semi < brace):
        end = text.find("\n", semi if semi >= 0 else at)
        return text[start:] if end < 0 else text[start : end + 1]
    depth = 0
    i = brace
    end = len(text)
    while i < end:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < end else ""
        if ch == "/" and nxt == "/":
            nl = text.find("\n", i + 2)
            i = end if nl < 0 else nl + 1
            continue
        if ch == "/" and nxt == "*":
            nested = 1
            i += 2
            while i < end and nested:
                if text[i] == "/" and i + 1 < end and text[i + 1] == "*":
                    nested += 1
                    i += 2
                elif text[i] == "*" and i + 1 < end and text[i + 1] == "/":
                    nested -= 1
                    i += 2
                else:
                    i += 1
            continue
        if ch == "r" and (nxt == '"' or (nxt == "#" and '"' in text[i : i + 4])):
            hashes = 0
            j = i + 1
            while j < end and text[j] == "#":
                hashes += 1
                j += 1
            if j < end and text[j] == '"':
                closer = '"' + "#" * hashes
                k = text.find(closer, j + 1)
                i = end if k < 0 else k + len(closer)
                continue
        if ch == '"':
            i += 1
            while i < end:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'":
            # A char literal opens a string; a lifetime or an apostrophe
            # in prose never does.
            if nxt == "\\" or (i + 2 < end and text[i + 2] == "'"):
                i += 2 if nxt != "\\" else 3
                while i < end and text[i] != "'":
                    i += 2 if text[i] == "\\" else 1
                i += 1
                continue
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    return None


def normalize_span(span):
    lines = [ln for ln in span.splitlines() if ln.strip() != CFG_DROPPED]
    return re.sub(r"\s+", " ", "\n".join(lines)).strip()


def load_anchors(path=ANCHORS):
    rows = []
    for lineno, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        if line.startswith("kind\t"):
            continue
        parts = line.split("\t")
        if len(parts) != 5:
            raise SystemExit(f"anchors.tsv:{lineno}: want 5 tab columns")
        rows.append((lineno,) + tuple(parts))
    return rows


def splitsources(root):
    sys.path.insert(0, str(root / "scripts" / "lib"))
    import splitsources as module

    return module


_SCAN_CACHE = {}


def module_family(ss, root, rel):
    """The anchor file plus its split-module kin, via the header graph."""
    chain = [rel]
    seen = {rel}
    current = rel
    for _ in range(10):
        try:
            parent = ss.header_parent_at(root, current)
        except AssertionError:
            parent = None
        if parent is None or parent in seen:
            break
        seen.add(parent)
        chain.append(parent)
        current = parent
    top = chain[-1]
    directory = top.rpartition("/")[0]
    if directory not in _SCAN_CACHE:
        _SCAN_CACHE[directory] = ss.scan_dir_at(root, directory)
    files, _ = ss.descendants_of(top, _SCAN_CACHE[directory])
    ordered = [top] + [f for f in files if f != top]
    for extra in chain:
        if extra not in ordered:
            ordered.append(extra)
    return top, ordered


def check_anchor(ss, root, kind, ref, rel, item, note):
    """Returns None when the anchor holds, else a one-line failure."""
    path = root / rel
    if not path.is_file():
        return f"{ref}: {rel} is missing"
    code = strip_comments(path.read_text())
    if kind == "def":
        if def_found(code, item):
            return None
        return f"{ref}: {rel} has no definition of `{item}`"
    if kind == "text":
        if item in code:
            return None
        return f"{ref}: {rel} has no code occurrence of `{item}`"
    if kind == "verbatim":
        try:
            upstream_rel, _, upstream_item = note.partition("::")
        except ValueError:
            return f"{ref}: bad verbatim upstream `{note}`"
        if not upstream_rel or not upstream_item:
            return f"{ref}: bad verbatim upstream `{note}`"
        upstream_path = root / upstream_rel
        if not upstream_path.is_file():
            return f"{ref}: upstream {upstream_rel} is missing"
        ours = extract_span(path.read_text(), item)
        theirs = extract_span(upstream_path.read_text(), upstream_item)
        if ours is None:
            return f"{ref}: no `{item}` span in {rel}"
        if theirs is None:
            return f"{ref}: no `{upstream_item}` span in {upstream_rel}"
        if normalize_span(ours) == normalize_span(theirs):
            return None
        return f"{ref}: {rel} `{item}` drifted from {upstream_rel}"
    return f"{ref}: unknown kind `{kind}`"


def diagnose(ss, root, kind, rel, item):
    """Name the true holder inside the anchor file's module family."""
    try:
        top, family = module_family(ss, root, rel)
    except AssertionError as error:
        return f"({error})"
    holders = []
    for candidate in family:
        if candidate == rel:
            continue
        try:
            code = strip_comments((root / candidate).read_text())
        except OSError:
            continue
        if kind == "def":
            hit = def_found(code, item)
        elif kind == "text":
            hit = item in code
        else:
            hit = extract_span(code, item) is not None
        if hit:
            holders.append(candidate)
    if holders:
        return f"(item lives in {', '.join(holders)}; family of {top})"
    return f"(item is nowhere in the {top} family: {', '.join(family)})"


def grounding(rows):
    """Every anchor ref prefixes and every non-crate file is cited."""
    callers = CALLERS.read_text()
    problems = []
    for _, kind, ref, rel, _item, _note in rows:
        prefix = ref.split("-")[0]
        if prefix not in callers:
            problems.append(f"{ref}: CALLERS.md never mentions `{prefix}`")
        if kind != "verbatim" and not rel.startswith("crates/"):
            if rel not in callers and Path(rel).name not in callers:
                problems.append(f"{ref}: CALLERS.md never cites `{rel}`")
    return problems


def run_check(root, anchors=ANCHORS):
    ss = splitsources(root)
    rows = load_anchors(anchors)
    failures = []
    for _lineno, kind, ref, rel, item, note in rows:
        failure = check_anchor(ss, root, kind, ref, rel, item, note)
        if failure is not None:
            hint = (
                diagnose(ss, root, kind, rel, item)
                if kind in ("def", "text")
                else ""
            )
            failures.append(f"{failure} {hint}".rstrip())
    failures.extend(grounding(rows))
    for failure in failures:
        print(f"anchor FAIL: {failure}")
    print(f"anchors: {len(rows) - len(failures)}/{len(rows)} hold")
    return 1 if failures else 0


def run_self_test(root):
    """Plant one mis-anchor per row; pass iff every plant is caught."""
    ss = splitsources(root)
    rows = load_anchors()
    missed = 0
    checked = 0
    for _lineno, kind, ref, rel, item, note in rows:
        if kind == "verbatim":
            continue
        checked += 1
        try:
            _top, family = module_family(ss, root, rel)
        except AssertionError:
            family = [rel]
        wrong = next((f for f in family if f != rel), None)
        if wrong is None:
            wrong = "Cargo.toml"
            probe = check_anchor(ss, root, kind, ref, wrong, item, note)
        else:
            probe = check_anchor(ss, root, kind, ref, wrong, item, note)
            if probe is None:
                wrong = "Cargo.toml"
                probe = check_anchor(ss, root, kind, ref, wrong, item, note)
        if probe is None:
            print(f"self-test MISS: mis-anchored {ref} still holds")
            missed += 1
    print(f"self-test: {checked - missed}/{checked} mis-anchors caught")
    return 1 if missed else 0


def main(argv):
    if (
        len(argv) not in (3, 4)
        or argv[1] not in ("--check", "--self-test")
        or (argv[1] == "--self-test" and len(argv) != 3)
    ):
        print(
            "usage: check_anchors.py (--check <repo-root> [anchors.tsv]"
            " | --self-test <repo-root>)",
            file=sys.stderr,
        )
        return 2
    root = Path(argv[2]).resolve()
    if argv[1] == "--check":
        return run_check(root, Path(argv[3]) if len(argv) == 4 else ANCHORS)
    return run_self_test(root)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
