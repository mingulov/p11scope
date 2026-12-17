#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Prose line cites: every `file.rs:line` cite names its exact line.

CALLERS.md, ORACLE.md and the differential harness cite in-tree line
numbers as prose pointers (`ScanLimits` (`src/discovery/scan.rs:153`)).
Those numbers drift when production files change. This checker keeps
them honest, fail-closed: it tokenises every cite-shaped string in
the three docs, backticked or not, and each one must resolve or be
reviewed:

* every full-path cite (`src/...`, `crates/...`, or a `src/`-relative
  path such as `scan/budget.rs`) resolves to exactly one production
  file and every cited line is in bounds (ranges: both ends, ordered);
* every short cite (`engine.rs:1506`) resolves by unique basename in
  the production scope -- an ambiguous basename is red, so the author
  qualifies it to a full path; a file outside the scope is red;
* every continuation (`:159-160`) resolves to the nearest preceding
  cite (or bare `` `file.rs` `` span) in its scope: the same line in
  Markdown, the contiguous comment block in Rust. No anchor in scope
  is red, so cross-item continuations must be qualified by hand;
* a cite paired with an identifier (`` `Name` (`file.rs:line`) `` or
  `` `file.rs:line` `name` ``) additionally requires that token on the
  cited line itself (a range: on one of its lines), so a number one
  line off its item fails;
* every cited number is exact against the needle inventory
  (`cites.tsv`, rules in `cite_needles.py`): one row per cited line
  number -- every part's start (`lo`) and every range's end (`hi`) --
  keyed by (doc, doc line, the cite's file part, its occurrence on the
  line, part index, end); the number itself is not key, so a
  hand-edited number is judged by its needle. The needle must sit in
  the code of its line, never in a comment; a bare identifier on its
  own declaration line must carry the declaration shape (`struct X`,
  `fn x`, ...); a range end holds its own needle, and `}` passes only
  on the brace that returns to the start line's depth. A `Sites:`
  footer declaration cited on its row needs a declaration needle.
  Every number has exactly one row and every row a number. `--fix`
  re-keys rows after a prose edit, moves each drifted number to the
  nearest line passing its rule (refusing a tie or a vanished needle)
  and shapes bare declaration needles;
* every prose cite is a single-line backticked span. A cite-shaped
  string outside backticks, a bare continuation, a parenthesised
  `name:line` shorthand, and a backticked `.rs`-less `name:line` are
  all red unless the exact string is listed in CITE_ALLOWLIST with a
  reason. An allowlist entry that matches nothing is stale and red.

`::` identity refs belong to the anchor table, not to this check, and
are skipped. A `/...` part is an intentional open range and checks
only its anchor line.
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cite_needles import (  # noqa: E402  (sibling module under python3 -I)
    declare_needles,
    endpoints,
    fix_docs as fix_needle_docs,
    footer_failures,
    load_needles,
    needle_failures,
    rekey,
    sink_parts,
    write_needles,
)

DOCS = ("CALLERS.md", "ORACLE.md", "tests/support/harness.rs")
NEEDLES = "cites.tsv"
# Reviewed cite exemptions: exact cite-shaped string -> reason. Covers
# strings that look like cites but are not (samples, notation); an
# entry that matches nothing is stale and fails.
CITE_ALLOWLIST: dict[str, str] = {}

SPAN = re.compile(r"`([^`]*)`")
CITE = re.compile(r"([A-Za-z_][\w./-]*\.rs):(.+)")
BARE = re.compile(r"[A-Za-z_][\w./-]*\.rs")
CONT = re.compile(r":(.+)")
RS_LESS = re.compile(r"[A-Za-z_][\w./-]*:\d[\d/\-.]*")
RAW_CITE = re.compile(r"(?<![\w./-])([A-Za-z_][\w./-]*\.rs:[^\s`'\"(),;:\[\]{}!?]+)")
RAW_CONT = re.compile(r"(?<![\w./:])(:\d[\d/\-.]*)")
RAW_PAREN = re.compile(r"\(([A-Za-z_][\w./-]*:\d[^)]*)\)")
IDENT = re.compile(r"[A-Za-z_][\w.]*")
PAIR_AFTER = re.compile(
    r"`([A-Za-z_][\w.]*)`\s*\(\s*`([A-Za-z_][\w./-]*\.rs:[\d/\-.]+|:[\d/\-.]+)`"
)
PAIR_BEFORE = re.compile(
    r"`([A-Za-z_][\w./-]*\.rs:[\d/\-.]+|:[\d/\-.]+)`\s+`([A-Za-z_][\w.]*)`"
)


def production_scope(root: str) -> list[str]:
    """Production Rust files a cite may resolve to (no tests/fixtures)."""
    found: list[str] = []
    for pattern in ("src/**/*.rs", "crates/**/src/**/*.rs"):
        for path in glob.glob(os.path.join(root, pattern), recursive=True):
            rel = os.path.relpath(path, root)
            parts = rel.split(os.sep)
            if "test_support" in parts or "tests" in parts or "fixtures" in parts:
                continue
            found.append(rel)
    return sorted(found)


def tree_files(root: str) -> list[str]:
    """Every Rust file under `src/` and `crates/`, for scope diagnosis."""
    found: list[str] = []
    for pattern in ("src/**/*.rs", "crates/**/*.rs"):
        for path in glob.glob(os.path.join(root, pattern), recursive=True):
            found.append(os.path.relpath(path, root))
    return sorted(found)


def resolve(
    path: str, scope: list[str], tree: list[str]
) -> tuple[str | None, str | None]:
    """Resolve a cited path to one scope file.

    Returns (file, None) on success, else (None, reason) with reason
    one of `cite-ambiguous`, `cite-out-of-scope`, `cite-unresolved`.
    """
    if "/" in path:
        matches = [f for f in scope if f == path or f.endswith("/" + path)]
        if len(matches) == 1:
            return matches[0], None
        if len(matches) > 1:
            return None, "cite-ambiguous"
        if any(f == path or f.endswith("/" + path) for f in tree):
            return None, "cite-out-of-scope"
        return None, "cite-unresolved"
    matches = [f for f in scope if f.rsplit("/", 1)[-1] == path]
    if len(matches) == 1:
        return matches[0], None
    if len(matches) > 1:
        return None, "cite-ambiguous"
    if any(f.rsplit("/", 1)[-1] == path for f in tree):
        return None, "cite-out-of-scope"
    return None, "cite-unresolved"


def parse_spec(spec: str) -> list[tuple[int, int]] | None:
    """Parse `N`, `N-M`, `N/M/...` into [(lo, hi)]; None when malformed."""
    out: list[tuple[int, int]] = []
    for part in spec.split("/"):
        if part == "...":
            continue
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
        if not match:
            return None
        lo = int(match.group(1))
        hi = int(match.group(2)) if match.group(2) else lo
        out.append((lo, hi))
    return out or None


def check_doc(
    root: str,
    rel: str,
    scope: list[str],
    tree: list[str],
    lens: dict[str, list[str]],
    allowlist: dict[str, str],
    used: set[str],
    sink: list | None = None,
) -> tuple[list[str], int, int, int]:
    """Check one doc; returns (failures, cites, pairs, allowed)."""
    failures: list[str] = []
    cites = pairs = allowed = 0
    lines = open(os.path.join(root, rel), encoding="utf-8").read().splitlines()
    is_rs = rel.endswith(".rs")
    block_anchors: list[tuple[str, str]] = []  # (path, spec) in this .rs block

    def lines_of(path: str) -> list[str]:
        if path not in lens:
            with open(os.path.join(root, path), encoding="utf-8") as handle:
                lens[path] = handle.read().splitlines()
        return lens[path]

    def fail(no: int, span: str, reason: str) -> None:
        failures.append(f"cite-fail\t{rel}:{no}\t`{span}`\t{reason}")

    def check_lines(
        no: int, span: str, path: str, spec: str, silent: bool = False
    ) -> tuple[str, list[tuple[int, int]]] | None:
        """Resolve + bounds-check; returns (file, ranges) or None."""
        resolved, reason = resolve(path, scope, tree)
        if resolved is None:
            if not silent:
                fail(no, span, reason or "cite-unresolved")
            return None
        ranges = parse_spec(spec)
        if ranges is None:
            if not silent:
                fail(no, span, "cite-malformed")
            return None
        total = len(lines_of(resolved))
        for lo, hi in ranges:
            if lo < 1 or hi > total or lo > hi:
                if not silent:
                    fail(no, span, f"cite-out-of-bounds lines={total}")
                return None
        if sink is not None and not silent:
            head = span.rpartition(":")[0]
            occ = 1 + sum(
                1 for row in sink
                if row[:2] == (rel, no) and row[2].rpartition(":")[0] == head
            )
            sink.append((rel, no, span, resolved, ranges, occ))
        return resolved, ranges

    def sweep(no: int, line: str, covered: list[tuple[int, int]]) -> None:
        """Fail-closed pass: bare cite-shaped strings must be allowlisted."""
        nonlocal allowed

        def inside(start: int, end: int) -> bool:
            return any(begin <= start and end <= stop for begin, stop in covered)

        for match in RAW_CITE.finditer(line):
            token = match.group(1)
            if inside(match.start(1), match.end(1)):
                continue
            if token in allowlist:
                used.add(token)
                allowed += 1
                continue
            fail(no, token, "cite-unbackticked")
        for match in RAW_CONT.finditer(line):
            token = match.group(1)
            if inside(match.start(1), match.end(1)):
                continue
            if token in allowlist:
                used.add(token)
                allowed += 1
                continue
            fail(no, token, "cite-bare-continuation")
        for match in RAW_PAREN.finditer(line):
            inner = match.group(1)
            if ".rs" in inner.split(":")[0]:
                continue  # The cite token rule owns `.rs` shapes.
            if inside(match.start(1), match.end(1)):
                continue
            if inner in allowlist:
                used.add(inner)
                allowed += 1
                continue
            fail(no, inner, "cite-paren-shorthand")

    for no, line in enumerate(lines, 1):
        stripped = line.strip()
        if is_rs and not stripped.startswith("//"):
            block_anchors = []
        spans = SPAN.findall(line)
        intervals = [(m.start(), m.end()) for m in SPAN.finditer(line)]
        line_anchors: list[tuple[str, str]] = []
        cont_files: dict[str, str] = {}
        for span in spans:
            if "::" in span:
                continue  # Identity ref: the anchor table's business.
            if span in allowlist:
                used.add(span)
                allowed += 1
                continue
            cite = CITE.fullmatch(span)
            if cite and "/" in cite.group(1):
                line_anchors.append((cite.group(1), cite.group(2)))
                cites += 1
                check_lines(no, span, cite.group(1), cite.group(2))
            elif cite:
                line_anchors.append((cite.group(1), cite.group(2)))
                cites += 1
                check_lines(no, span, cite.group(1), cite.group(2))
            elif CONT.fullmatch(span):
                cites += 1
                pool = block_anchors + line_anchors if is_rs else line_anchors
                if not pool:
                    fail(no, span, "cite-continuation-without-anchor")
                    continue
                anchor_path, _ = pool[-1]
                bare = BARE.fullmatch(anchor_path)
                got = check_lines(
                    no, span, bare.group(0) if bare else anchor_path,
                    CONT.fullmatch(span).group(1),  # type: ignore[union-attr]
                )
                # A continuation does not re-anchor later continuations,
                # but pairing reuses the file it resolved to.
                if got is not None:
                    cont_files[span] = got[0]
            elif BARE.fullmatch(span):
                line_anchors.append((span, ""))
            elif RS_LESS.fullmatch(span):
                cites += 1
                fail(no, span, "cite-unparseable")
        if is_rs and stripped.startswith("//"):
            block_anchors += line_anchors
        sweep(no, line, intervals)
        # Identifier pairing on this line.
        seen: set[tuple[str, str]] = set()
        for ident, cite_span in PAIR_AFTER.findall(line) + [
            (i, c) for c, i in PAIR_BEFORE.findall(line)
        ]:
            if (ident, cite_span) in seen:
                continue
            seen.add((ident, cite_span))
            cite_m = CITE.fullmatch(cite_span)
            cont_m = CONT.fullmatch(cite_span)
            target: tuple[str, list[tuple[int, int]]] | None = None
            if cite_m:
                target = check_lines(
                    no, cite_span, cite_m.group(1), cite_m.group(2), silent=True
                )
            elif cont_m and cite_span in cont_files:
                ranges = parse_spec(cont_m.group(1))
                if ranges is not None:
                    target = (cont_files[cite_span], ranges)
            if target is None:
                continue  # Already reported by the cite check.
            pairs += 1
            resolved, ranges = target
            window = [
                lines_of(resolved)[number - 1]
                for lo, hi in ranges
                for number in range(lo, hi + 1)
            ]
            tokens = [IDENT.fullmatch(tok) for tok in ident.split(".")]
            needles = [
                tok for tok, ok in zip(ident.split("."), tokens) if ok
            ]
            found = any(
                re.search(rf"\b{re.escape(needle)}\b", text)
                for needle in needles
                for text in window
            )
            if not found:
                fail(no, f"{ident} @ {cite_span}", "cite-ident-not-on-line")
    return failures, cites, pairs, allowed


def stale_allowlist_failures(
    allowlist: dict[str, str], used: set[str]
) -> list[str]:
    """One failure per allowlist entry that matched nothing."""
    return [
        f"cite-fail\tallowlist:{token}\t`{token}`\tcite-stale-allowlist"
        for token in sorted(allowlist)
        if token not in used
    ]


# --------------------------------------------------------------------------
# Needle inventory: every cited number is exact against its named item.
# --------------------------------------------------------------------------


def fix_docs(root: str, crate: str, sink: list, rows: list[tuple],
             lens: dict[str, list[str]]) -> tuple[list[tuple], list[str]]:
    """`cite_needles.fix_docs` with this checker's span grammar."""
    return fix_needle_docs(root, crate, sink, rows, lens, SPAN, CITE, CONT)


def run_check(root: str, crate: str) -> int:
    """Check the crate docs; print failures; return the exit status."""
    scope = production_scope(root)
    tree = tree_files(root)
    lens: dict[str, list[str]] = {}
    failures: list[str] = []
    cites = pairs = allowed = 0
    used: set[str] = set()
    sink: list = []
    for doc in DOCS:
        rel = os.path.join(crate, doc)
        doc_out = check_doc(root, rel, scope, tree, lens, CITE_ALLOWLIST, used, sink)
        failures += doc_out[0]
        cites += doc_out[1]
        pairs += doc_out[2]
        allowed += doc_out[3]
    failures += stale_allowlist_failures(CITE_ALLOWLIST, used)
    rows, bad_rows = load_needles(os.path.join(root, crate, NEEDLES))
    failures += bad_rows
    parts = sink_parts(sink, crate)
    failures += needle_failures(parts, rows, lens, root)
    failures += footer_failures(root, crate, DOCS, parts, rows)
    numbers = len(endpoints(parts))
    for failure in failures:
        print(failure)
    if failures:
        print(
            f"cites FAIL cites={cites} pairs={pairs} "
            f"allowed={allowed} needles={numbers} failures={len(failures)}"
        )
        return 1
    print(
        f"cites OK cites={cites} pairs={pairs} allowed={allowed} "
        f"needles={numbers}"
    )
    return 0


def run_fix(root: str, crate: str) -> int:
    """Re-key moved rows, move drifted numbers, then re-check."""
    scope = production_scope(root)
    tree = tree_files(root)
    lens: dict[str, list[str]] = {}
    used: set[str] = set()
    sink: list = []
    for doc in DOCS:
        check_doc(root, os.path.join(crate, doc), scope, tree, lens,
                  CITE_ALLOWLIST, used, sink)
    path = os.path.join(root, crate, NEEDLES)
    rows, bad_rows = load_needles(path)
    if bad_rows:
        print("\n".join(bad_rows))
        return 1
    parts = sink_parts(sink, crate)
    keys = [key for key, *_ in endpoints(parts)]
    if set(keys) != {key for key, _ in rows}:
        keyed = rekey(keys, rows)
        if keyed is None:
            print("fix-refused\tinventory\t-\tcites were added, removed or "
                  "respelled: edit cites.tsv by hand")
            return 1
        rows = keyed
        print("fix-rekeyed\tinventory\t-\tdoc lines moved")
    rows, report = fix_docs(root, crate, sink, rows, lens)
    sink = []
    for doc in DOCS:
        check_doc(root, os.path.join(crate, doc), scope, tree, {},
                  CITE_ALLOWLIST, set(), sink)
    rows, declared = declare_needles(sink_parts(sink, crate), rows, {}, root)
    write_needles(path, sink_parts(sink, crate), rows)
    for line in report + declared:
        print(line)
    return run_check(root, crate)


def run_self_test() -> int:
    """Kill every check on a synthetic root; the red set must be exact."""
    import tempfile

    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="check-cites-") as root:
        src = os.path.join(root, "src")
        os.makedirs(os.path.join(src, "twin"))
        os.makedirs(os.path.join(src, "other"))
        os.makedirs(os.path.join(root, "crates", "demo", "src"))
        os.makedirs(os.path.join(src, "test_support"))
        alpha = ["// filler"] * 60
        alpha[4] = "pub struct NearIdent {}"
        alpha[19:23] = ["fn helper() {", "    let budget = 1;", "    budget", "}"]
        alpha[24] = "let twinline = 0;"
        alpha[34] = "let twinline = 0;"
        alpha[39:51] = [
            "/// Documented in prose", "pub struct Documented {", "    field: u32,",
            "}", "", "impl Documented {", "    fn spent(&self) -> u32 {",
            "        self.field // Trailing", "    }", "}", "",
            "let made = Documented { field: 1 };", "",
            " * Documented in a block comment", "", "    *made.field -= 1;",
            "", "let used = made.spent();",
        ]
        with open(os.path.join(src, "alpha.rs"), "w", encoding="utf-8") as handle:
            handle.write("\n".join(alpha) + "\n")
        for twin in ("twin", "other"):
            with open(
                os.path.join(src, twin, "thing.rs"), "w", encoding="utf-8"
            ) as handle:
                handle.write("// twin\n" * 10)
        with open(
            os.path.join(root, "crates", "demo", "src", "solo.rs"),
            "w",
            encoding="utf-8",
        ) as handle:
            handle.write("// solo\n" * 10)
        with open(os.path.join(src, "test_support", "place.rs"), "w", encoding="utf-8") as handle:
            handle.write("// outside the production scope\n" * 10)
        os.makedirs(os.path.join(src, "tests"))
        with open(os.path.join(src, "tests", "oos.rs"), "w", encoding="utf-8") as handle:
            handle.write("// outside the production scope\n" * 10)
        for side in ("a", "b"):
            os.makedirs(os.path.join(src, side, "dup"))
            with open(os.path.join(src, side, "dup", "x.rs"), "w", encoding="utf-8") as handle:
                handle.write("// ambiguous suffix twin\n" * 10)
        allowlist = {
            "elsewhere/file.rs:99": "unresolvable but reviewed (span plant)",
            "ok-bare.rs:2": "bare but reviewed (sweep plant)",
            "stale-entry.rs:1": "matches nothing (staleness plant)",
        }
        good_md = "\n".join(
            [
                "`NearIdent` (`src/alpha.rs:5`)",
                "`src/alpha.rs:5/28`",
                "`src/alpha.rs:6-10/...`",
                "`solo.rs:3` and `:5`",
                "`alpha.rs:55`",
                "`src/alpha.rs::struct NearIdent`",
                "`JustProse` and `work <= 4`",
                "`elsewhere/file.rs:99`",
                "",
            ]
        )
        bad_md = "\n".join(
            [
                "`src/alpha.rs:999`",  # 1: out of bounds
                "`src/alpha.rs:10-5`",  # 2: inverted range
                "`src/nope.rs:1`",  # 3: unknown file
                "`thing.rs:1`",  # 4: ambiguous twin basename
                "`ghost.rs:1`",  # 5: unknown basename
                "`lonely :3`",  # 6: not a cite (control, must pass)
                "`FarGone` (`src/alpha.rs:5`)",  # 7: ident absent
                "`src/alpha.rs:5x`",  # 8: malformed spec
                "`NearIdent` (`src/alpha.rs:55`)",  # 9: ident out of window
                "`alpha.rs` then `:999`",  # 10: cont out of bounds
                "`orphan` `:3`",  # 11: orphan continuation, no same-line anchor
                "see src/alpha.rs:5 for the shape",  # 12: unbackticked cite
                "`src/test_support/place.rs:2`",  # 13: outside the scope
                "(shorthand:12) points at the helper",  # 14: paren shorthand
                "`shorthand:12`",  # 15: backticked .rs-less shorthand
                "reviewed ok-bare.rs:2 sample",  # 16: allowlisted bare (pass)
                "see :99 for more",  # 17: bare continuation
                "`oos.rs:2`",  # 18: short cite outside the scope
                "`dup/x.rs:2`",  # 19: ambiguous full-path suffix
                "`NearIdent` (`src/alpha.rs:6`)",  # 20: ident one line off
                "",
            ]
        )
        good_rs = "\n".join(
            [
                "//! Block anchor `src/alpha.rs:5` then cont below:",
                "//! uses `:7` here.",
                "pub fn f() {}",
                "",
            ]
        )
        bad_rs = "\n".join(
            [
                "//! Anchor `src/alpha.rs:5`.",
                "pub fn h() {}",
                "//! Orphan `:9` after code.",
                "",
            ]
        )
        for name, text in (
            ("GOOD.md", good_md),
            ("BAD.md", bad_md),
            ("good.rs", good_rs),
            ("bad.rs", bad_rs),
        ):
            with open(os.path.join(root, name), "w", encoding="utf-8") as handle:
                handle.write(text)
        scope = production_scope(root)
        tree = tree_files(root)
        lens: dict[str, list[str]] = {}
        used: set[str] = set()
        for name in ("GOOD.md", "good.rs"):
            got, _, _, _ = check_doc(root, name, scope, tree, lens, allowlist, used)
            if got:
                failures.append(f"self-test: {name} should pass, got {got}")
        expected = {
            "BAD.md:1": "cite-out-of-bounds",
            "BAD.md:2": "cite-out-of-bounds",
            "BAD.md:3": "cite-unresolved",
            "BAD.md:4": "cite-ambiguous",
            "BAD.md:5": "cite-unresolved",
            "BAD.md:7": "cite-ident-not-on-line",
            "BAD.md:8": "cite-malformed",
            "BAD.md:9": "cite-ident-not-on-line",
            "BAD.md:10": "cite-out-of-bounds",
            "BAD.md:11": "cite-continuation-without-anchor",
            "BAD.md:12": "cite-unbackticked",
            "BAD.md:13": "cite-out-of-scope",
            "BAD.md:14": "cite-paren-shorthand",
            "BAD.md:15": "cite-unparseable",
            "BAD.md:17": "cite-bare-continuation",
            "BAD.md:18": "cite-out-of-scope",
            "BAD.md:19": "cite-ambiguous",
            "BAD.md:20": "cite-ident-not-on-line",
            "bad.rs:3": "cite-continuation-without-anchor",
            "allowlist:stale-entry.rs:1": "cite-stale-allowlist",
        }
        seen: dict[str, str] = {}
        for name in ("BAD.md", "bad.rs"):
            got, _, _, _ = check_doc(root, name, scope, tree, lens, allowlist, used)
            for line in got:
                parts = line.split("\t")
                seen[parts[1]] = parts[3].split(" ")[0]
        for line in stale_allowlist_failures(allowlist, used):
            parts = line.split("\t")
            seen[parts[1]] = parts[3].split(" ")[0]
        if seen != expected:
            failures.append(
                f"self-test: red set mismatch:\n got={sorted(seen.items())}\n"
                f" want={sorted(expected.items())}"
            )
        failures += needle_self_test(root, scope, tree, lens)
    if failures:
        print("\n".join(failures))
        return 1
    # Kills: 20 cite red-set rows; 19 needle red-set rows (off-line,
    # continuation, superstring, range start, missing, duplicate, three
    # unclosed brace ends, end needle off, doc line, comment tail, block
    # comment, two bare declarations, brace start, two footers uncited,
    # stale); 3 --fix refusals; the respelled re-key; 8 load refusals
    # (weak bare, weak punctuation, four malformed, empty, missing
    # file). Passes: 5 cite
    # controls, 10 green needle lines, 4 --fix moves, the --fix
    # declaration shape, the moved-lines re-key, 3 loads.
    print("cites self-test OK kills=51 passes=24")
    return 0


def needle_self_test(root: str, scope: list[str], tree: list[str],
                     lens: dict[str, list[str]]) -> list[str]:
    """Kill every needle rule and every `--fix` outcome on `src/alpha.rs`.

    alpha.rs: `struct NearIdent` on 5; `fn helper` 20-23 (`let budget`
    on 21, `budget` on 22, `}` on 23); `let twinline` on 25 and 35; a
    doc line naming `Documented` on 40; `struct Documented` 41-43;
    `impl Documented` 45-49 with `fn spent(` 46-48 and a `// Trailing`
    tail on 47; a use `Documented { field` on 51; a block-comment line
    on 53; a deref statement on 55; a method use `made.spent()` on 57.
    """
    failures: list[str] = []
    crate = "kit"
    os.makedirs(os.path.join(root, crate), exist_ok=True)
    footer = " Sites: `src/alpha.rs::struct Documented`"
    cases = [  # (doc text, lo needle(s) per cite, hi needle(s) per cite)
        ("`src/alpha.rs:5`", ["struct NearIdent"], []),  # 1: correct
        ("`src/alpha.rs:6`", ["struct NearIdent"], []),  # 2: shifted one line
        ("`alpha.rs:5` and `:20`", ["struct NearIdent", "fn helper"], []),  # 3
        ("`alpha.rs:5` and `:25`", ["struct NearIdent", "fn helper"], []),  # 4: cont off
        ("`src/alpha.rs:5`", ["Near"], []),  # 5: superstring needle
        ("`src/alpha.rs:20-23`", ["fn helper"], ["}"]),  # 6: brace end closes
        ("`src/alpha.rs:19-23`", ["fn helper"], ["}"]),  # 7: range start off
        ("`src/alpha.rs:5`", None, []),  # 8: no inventory row
        ("`src/alpha.rs:20`", ["fn helper"], []),  # 9: duplicated row
        ("`src/alpha.rs:20-22`", ["fn helper"], ["}"]),  # 10: brace end inside
        ("`src/alpha.rs:41-48`", ["struct Documented"], ["}"]),  # 11: closes the fn only
        ("`src/alpha.rs:41-49`", ["struct Documented"], ["}"]),  # 12: closes the impl
        ("`src/alpha.rs:21-22`", ["let budget"], ["budget"]),  # 13: end needle holds
        ("`src/alpha.rs:21-23`", ["let budget"], ["budget"]),  # 14: end needle off
        ("`src/alpha.rs:40`", ["Documented"], []),  # 15: doc-comment line
        ("`src/alpha.rs:41`", ["Documented"], []),  # 16: bare on its declaration
        ("`src/alpha.rs:47`", ["Trailing"], []),  # 17: comment tail
        ("`src/alpha.rs:46`", ["fn spent("], []),  # 18: declaration needle
        ("`src/alpha.rs:47`", ["self.field"], []),  # 19: use needle on code
        ("`src/alpha.rs:23`", ["}"], []),  # 20: brace as a start needle
        ("`src/alpha.rs:51`" + footer, ["Documented { field"], []),  # 21: footer uncited
        ("`src/alpha.rs:41`" + footer, ["struct Documented"], []),  # 22: footer cited
        ("`src/alpha.rs:45`", ["impl Documented"], []),  # 23: impl shape
        ("`src/alpha.rs:45`", ["Documented"], []),  # 24: bare on its impl
        ("`src/alpha.rs:22-48`", ["budget"], ["}"]),  # 25: brace dips below the start
        ("`src/alpha.rs:53`", ["Documented"], []),  # 26: block-comment line
        ("`src/alpha.rs:55`", ["*made.field -= 1"], []),  # 27: a deref is code
        ("`src/alpha.rs:57` Sites: `src/alpha.rs::Documented::spent`",
         ["made.spent()"], []),  # 28: kind-less footer method uncited
    ]
    with open(os.path.join(root, crate, "NEEDLE.md"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(text for text, _, _ in cases) + "\n")
    sink: list = []
    check_doc(root, os.path.join(crate, "NEEDLE.md"), scope, tree, lens, {}, set(), sink)
    parts = sink_parts(sink, crate)
    rows = []
    for key, *_ in parts:
        _, los, his = cases[key[1] - 1]
        if los is not None:
            index = 0 if key[2] else len(los) - 1
            rows.append((key + ("lo",), los[index]))
            if his:
                rows.append((key + ("hi",), his[0]))
    rows.append((("NEEDLE.md", 9, "src/alpha.rs", 1, 0, "lo"), "fn helper"))
    rows.append((("NEEDLE.md", 99, "src/alpha.rs", 1, 0, "lo"), "struct NearIdent"))
    got = sorted(
        (cells[1], cells[3].split(" ")[0])
        for cells in (
            line.split("\t")
            for line in needle_failures(parts, rows, lens, root)
            + footer_failures(root, crate, ("NEEDLE.md",), parts, rows)
        )
    )
    want = sorted(
        (f"NEEDLE.md:{no}", reason)
        for no, reason in (
            (2, "cite-needle-off-line"), (4, "cite-needle-off-line"),
            (5, "cite-needle-off-line"), (7, "cite-needle-off-line"),
            (8, "cite-needle-missing"), (9, "cite-needle-duplicate"),
            (10, "cite-needle-brace-unclosed"), (11, "cite-needle-brace-unclosed"),
            (14, "cite-needle-off-line"), (15, "cite-needle-in-comment"),
            (16, "cite-needle-not-declaration"), (17, "cite-needle-in-comment"),
            (20, "cite-needle-brace-start"), (21, "cite-footer-declaration-uncited"),
            (24, "cite-needle-not-declaration"), (25, "cite-needle-brace-unclosed"),
            (26, "cite-needle-in-comment"), (28, "cite-footer-declaration-uncited"),
            (99, "cite-needle-stale"),
        )
    )
    if got != want:
        failures.append(f"self-test: needle red set mismatch:\n got={got}\n want={want}")
    # Re-key: moved lines re-key; a respelled cite refuses.
    keys = [key for key, *_ in endpoints(parts)]
    moved = [(k, n) for k, n in rows if k[1] <= 3]
    shifted = [((k[0], k[1] + 1) + k[2:], n) for k, n in moved]
    if rekey([k for k in keys if k[1] <= 3], shifted) != moved:
        failures.append("self-test: rekey did not restore moved lines")
    respelled = [((k[0], k[1], "src/other.rs") + k[3:], n) for k, n in rows[:1]]
    if rekey(keys[:1], respelled) is not None:
        failures.append("self-test: rekey accepted a respelled cite")
    # --fix: moves (single, continuation, range start + brace end, brace
    # end alone), refusals (tie, vanished, end tie), a bare declaration kept.
    fix_cases = [
        ("`src/alpha.rs:6`", ["struct NearIdent"], [], "`src/alpha.rs:5`"),
        ("`alpha.rs:5` and `:25`", ["struct NearIdent", "fn helper"], [],
         "`alpha.rs:5` and `:20`"),
        ("`src/alpha.rs:21-24`", ["fn helper"], ["}"], "`src/alpha.rs:20-23`"),
        ("`src/alpha.rs:30`", ["let twinline"], [], None),
        ("`src/alpha.rs:5`", ["Vanished"], [], None),
        ("`src/alpha.rs:41-47`", ["struct Documented"], ["}"], "`src/alpha.rs:41-49`"),
        ("`src/alpha.rs:21-30`", ["let budget"], ["let twinline"], None),
        ("`src/alpha.rs:41`", ["Documented"], [], None),
    ]
    with open(os.path.join(root, crate, "FIX.md"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(text for text, *_ in fix_cases) + "\n")
    sink = []
    check_doc(root, os.path.join(crate, "FIX.md"), scope, tree, lens, {}, set(), sink)
    rows = []
    for key, *_ in sink_parts(sink, crate):
        _, los, his, _ = fix_cases[key[1] - 1]
        rows.append((key + ("lo",), los[0 if key[2] else len(los) - 1]))
        if his:
            rows.append((key + ("hi",), his[0]))
    _, report = fix_docs(root, crate, sink, rows, lens)
    with open(os.path.join(root, crate, "FIX.md"), encoding="utf-8") as handle:
        rewritten = handle.read()
    want_doc = "\n".join(after or text for text, _, _, after in fix_cases) + "\n"
    if rewritten != want_doc:
        failures.append(f"self-test: --fix rewrote {rewritten!r}, want {want_doc!r}")
    verdicts = sorted((line.split("\t")[0], line.split("\t")[1]) for line in report)
    if verdicts != [
        ("fix-moved", "FIX.md:1"), ("fix-moved", "FIX.md:2"), ("fix-moved", "FIX.md:3"),
        ("fix-moved", "FIX.md:6"), ("fix-refused", "FIX.md:4"),
        ("fix-refused", "FIX.md:5"), ("fix-refused", "FIX.md:7"),
    ]:
        failures.append(f"self-test: --fix verdicts {verdicts}")
    # The fixed doc re-checks green except the three refusals once the
    # bare declaration needle on line 8 takes its declaration shape.
    sink = []
    check_doc(root, os.path.join(crate, "FIX.md"), scope, tree, {}, {}, set(), sink)
    shaped, declared = declare_needles(sink_parts(sink, crate), rows, {}, root)
    if [line.split("\t")[1:4:2] for line in declared] != [
        ["FIX.md:8", "'Documented' -> 'struct Documented'"]
    ]:
        failures.append(f"self-test: --fix declarations {declared}")
    left = sorted(
        line.split("\t")[1]
        for line in needle_failures(sink_parts(sink, crate), shaped, {}, root)
    )
    if left != ["FIX.md:4", "FIX.md:5", "FIX.md:7"]:
        failures.append(f"self-test: after --fix the reds are {left}")
    return failures + load_self_test(root, crate)


def load_self_test(root: str, crate: str) -> list[str]:
    """Kill every inventory load refusal: weak, malformed, empty, missing."""
    failures: list[str] = []
    tsv = os.path.join(root, crate, "load.tsv")
    with open(tsv, "w", encoding="utf-8") as handle:
        handle.write(
            "# comment and blank lines are skipped\n\n"
            "N.md\t1\tsrc/alpha.rs:20\t1\t0\tlo\t_work\n"  # 3: weak bare
            "N.md\t2\tsrc/alpha.rs:20\t1\t0\tlo\tfn w(\n"  # 4: short qualified loads
            "N.md\t3\tsrc/alpha.rs:20\t1\t0\tlo\thelper\n"  # 5: six characters load
            "N.md\t4\tsrc/alpha.rs:20-23\t1\t0\thi\t);\n"  # 6: punctuation only
            "N.md\t5\tsrc/alpha.rs:20-23\t1\t0\thi\t}\n"  # 7: the brace end loads
            "N.md\t6\tsrc/alpha.rs:20\t1\t0\thelper\n"  # 8: six columns
            "N.md\t7\tsrc/alpha.rs:20\t1\t0\tmid\thelper\n"  # 9: unknown end
            "N.md\tx\tsrc/alpha.rs:20\t1\t0\tlo\thelper\n"  # 10: non-numeric line
            "N.md\t9\tsrc/alpha.rs:20\t1\t0\tlo\thelper\textra\n"  # 11: eight columns
            "N.md\t11\tsrc/alpha.rs:20\t1\t0\tlo\t  \n"  # 12: empty needle
        )
    loaded, bad = load_needles(tsv)
    got = [cells[1:4:2] for cells in (line.split("\t") for line in bad)]
    want = [
        ["N.md:1", "cite-needle-weak needle='_work'"],
        ["N.md:4", "cite-needle-weak needle=');'"],
        [f"{tsv}:8", "cite-needle-malformed"],
        [f"{tsv}:9", "cite-needle-malformed"],
        [f"{tsv}:10", "cite-needle-malformed"],
        [f"{tsv}:11", "cite-needle-malformed"],
        ["N.md:11", "cite-needle-empty"],
    ]
    if got != want:
        failures.append(f"self-test: load verdicts {got}, want {want}")
    if [needle for _, needle in loaded] != ["fn w(", "helper", "}"]:
        failures.append(f"self-test: good rows did not load: {loaded}")
    missing = os.path.join(root, crate, "absent.tsv")
    if load_needles(missing) != ([], [f"cite-fail\t{missing}\t-\tcite-needles-missing-file"]):
        failures.append("self-test: a missing inventory file loaded")
    return failures


def run_dump(root: str, crate: str) -> int:
    """Print every resolved cite as TSV (audit artifact, not a gate)."""
    scope = production_scope(root)
    tree = tree_files(root)
    lens: dict[str, list[str]] = {}
    used: set[str] = set()
    sink: list = []
    failures: list[str] = []
    for doc in DOCS:
        rel = os.path.join(crate, doc)
        doc_out = check_doc(root, rel, scope, tree, lens, CITE_ALLOWLIST, used, sink)
        failures += doc_out[0]
    for rel, no, span, resolved, ranges, _ in sorted(sink):
        cells = "/".join(f"{a}-{b}" if a != b else f"{a}" for a, b in ranges)
        print(f"{rel}:{no}\t`{span}`\t{resolved}\t{cells}")
    print(f"cites dump rows={len(sink)}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point: `--check`, `--fix`, `--dump-cites` or `--self-test`."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", metavar="ROOT", help="check the crate docs")
    parser.add_argument(
        "--dump-cites", metavar="ROOT", help="dump every resolved cite as TSV"
    )
    parser.add_argument(
        "--fix", metavar="ROOT",
        help="move drifted cite numbers to their needles, then check",
    )
    parser.add_argument(
        "crate",
        nargs="?",
        default="crates/shared/scopekit-credit",
        help="crate dir relative to ROOT",
    )
    parser.add_argument(
        "--self-test", action="store_true", help="run the killing self-test"
    )
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if args.check:
        return run_check(args.check, args.crate)
    if args.dump_cites:
        return run_dump(args.dump_cites, args.crate)
    if args.fix:
        return run_fix(args.fix, args.crate)
    parser.print_usage()
    return 2


if __name__ == "__main__":
    sys.exit(main())
