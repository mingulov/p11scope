#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Prose line-cite bounds: every `file.rs:line` cite names a live line.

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
  `` `file.rs:line` `name` ``) additionally requires that token within
  40 lines of the cited line, so an in-bounds-but-elsewhere number
  still fails while a cite into the paired item's own body passes;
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

NEARBY_RADIUS = 40
DOCS = ("CALLERS.md", "ORACLE.md", "tests/support/harness.rs")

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
            sink.append((rel, no, span, resolved, ranges))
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
            lo = min(a for a, _ in ranges) - NEARBY_RADIUS
            hi = max(b for _, b in ranges) + NEARBY_RADIUS
            window = lines_of(resolved)[max(0, lo - 1) : min(len(lines_of(resolved)), hi)]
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
                fail(no, f"{ident} @ {cite_span}", "cite-ident-not-nearby")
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


def run_check(root: str, crate: str) -> int:
    """Check the crate docs; print failures; return the exit status."""
    scope = production_scope(root)
    tree = tree_files(root)
    lens: dict[str, list[str]] = {}
    failures: list[str] = []
    cites = pairs = allowed = 0
    used: set[str] = set()
    for doc in DOCS:
        rel = os.path.join(crate, doc)
        doc_out = check_doc(root, rel, scope, tree, lens, CITE_ALLOWLIST, used)
        failures += doc_out[0]
        cites += doc_out[1]
        pairs += doc_out[2]
        allowed += doc_out[3]
    failures += stale_allowlist_failures(CITE_ALLOWLIST, used)
    for failure in failures:
        print(failure)
    if failures:
        print(
            f"cites FAIL cites={cites} pairs={pairs} "
            f"allowed={allowed} failures={len(failures)}"
        )
        return 1
    print(f"cites OK cites={cites} pairs={pairs} allowed={allowed}")
    return 0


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
            "BAD.md:7": "cite-ident-not-nearby",
            "BAD.md:8": "cite-malformed",
            "BAD.md:9": "cite-ident-not-nearby",
            "BAD.md:10": "cite-out-of-bounds",
            "BAD.md:11": "cite-continuation-without-anchor",
            "BAD.md:12": "cite-unbackticked",
            "BAD.md:13": "cite-out-of-scope",
            "BAD.md:14": "cite-paren-shorthand",
            "BAD.md:15": "cite-unparseable",
            "BAD.md:17": "cite-bare-continuation",
            "BAD.md:18": "cite-out-of-scope",
            "BAD.md:19": "cite-ambiguous",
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
    if failures:
        print("\n".join(failures))
        return 1
    print("cites self-test OK kills=19 passes=5")
    return 0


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
    for rel, no, span, resolved, ranges in sorted(sink):
        cells = "/".join(f"{a}-{b}" if a != b else f"{a}" for a, b in ranges)
        print(f"{rel}:{no}\t`{span}`\t{resolved}\t{cells}")
    print(f"cites dump rows={len(sink)}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point: `--check`, `--dump-cites` or `--self-test`."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", metavar="ROOT", help="check the crate docs")
    parser.add_argument(
        "--dump-cites", metavar="ROOT", help="dump every resolved cite as TSV"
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
    parser.print_usage()
    return 2


if __name__ == "__main__":
    sys.exit(main())
