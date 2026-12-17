# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Needle inventory for check_cites.py: every cited line number is exact.

`cites.tsv` holds one row per cited line number: the start of every
part and, for a range, its end as a second row. A row's needle must sit
in the code of its line (a `//`, `///`, `//!` or block-comment line, or
the comment tail of a line, never counts):

* a start needle names the cited item: when the line declares the
  needle's identifier, the needle must carry the declaration shape
  (`struct X`, `enum X`, `union X`, `trait X`, `type X`, `const X`,
  `static X`, `mod X`, `fn x`, `impl ... X`); a bare identifier there
  is red. A use needle (`budget.spend(1)`) is allowed on code lines;
* a range end holds its own needle on its end line. The needle `}` is
  the one shape for a closing brace and passes only when that brace
  returns the brace depth to the start line's level (brace-matched
  from the start line, never below it): it closes an item or block
  the range opened, not a neighbour's;
* a `Sites:` footer that names a declaration (`file.rs::struct X`) on
  a row which cites that file with a needle naming X needs at least
  one of those needles to carry X's declaration shape;
* a bare identifier needle under six characters, and a needle with no
  word character other than `}`, are weak and refused at load.

`--fix` moves drifted numbers to the nearest line passing the same rule
(a tie or no hit refuses) and gives a bare needle on its declaration
line the declaration shape.
"""

from __future__ import annotations

import os
import re

WEAK_NEEDLE = 6
BARE_NEEDLE = re.compile(r"\w+")
WORD = re.compile(r"\w")
DECL_KINDS = "struct|enum|union|trait|type|const|static|mod|fn"
ENDS = ("lo", "hi")
FOOTER_DECL = re.compile(
    r"`([A-Za-z_][\w./-]*\.rs)::(?:(" + DECL_KINDS + r") (\w+)|(?:\w+::)?(\w+))`"
)
NEEDLE_HEADER = "\n".join(
    [
        "# SPDX-License-Identifier: GPL-3.0-or-later",
        "# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>",
        "# Cite needles: one row per cited line number in CALLERS.md,",
        "# ORACLE.md and tests/support/harness.rs: `lo` for every part's",
        "# start, `hi` for a range's end. The needle must sit in the code of",
        "# its line (declaration shape where the line declares it; `}` only",
        "# on a brace closing back to the start's depth); see cite_needles.py.",
        "# check_cites.py --fix re-keys moved doc lines and re-anchors drift.",
        "# doc\tline\tspan\tocc\tpart\tend\tneedle",
    ]
)


def needle_on(text: str, needle: str) -> bool:
    """True when `needle` occurs in `text` with identifier boundaries.

    A needle that starts (ends) with a word character must not extend
    a longer identifier on that side: `Near` never matches `NearIdent`.
    """
    start = 0
    while True:
        at = text.find(needle, start)
        if at < 0:
            return False
        end = at + len(needle)
        left_ok = not (WORD.match(needle[0]) and at > 0 and WORD.match(text[at - 1]))
        right_ok = not (
            WORD.match(needle[-1]) and end < len(text) and WORD.match(text[end])
        )
        if left_ok and right_ok:
            return True
        start = at + 1


def code_part(line: str) -> str:
    """The code of a Rust line: comment lines and `//` tails removed."""
    stripped = line.lstrip()
    if stripped.startswith(("//", "/*")) or re.match(r"\*(\s|/|$)", stripped):
        return ""
    quote = None
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if char == "\\":
                index += 1
            elif char == quote:
                quote = None
        elif char == '"':
            quote = char
        elif line.startswith("//", index):
            return line[:index]
        index += 1
    return line


def declares(text: str, name: str) -> str | None:
    """The declaration of `name` in `text` (`struct X`, `impl<..> X`) or None."""
    match = re.search(r"\b(?:" + DECL_KINDS + r")\s+" + re.escape(name) + r"\b", text)
    if match:
        return match.group(0)
    match = re.search(r"\bimpl\b[^{;]*?\b" + re.escape(name) + r"\b", text)
    return match.group(0) if match else None


def declaration_of(code: str) -> str | None:
    """The item a code line declares (`fn slice`, `impl<'a> Credit<'a>`)."""
    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
    match = re.search(
        r"\b(?:" + DECL_KINDS + r")\s+(?!(?:fn|unsafe|extern|mut)\b)\w+", code
    )
    if match:
        return match.group(0)
    match = re.search(r"\bimpl\b[^{;]*?(?=\s*(?:\{|\bwhere\b|$))", code)
    return match.group(0).strip() if match else None


def brace_close_ok(lines: list[str], lo: int, hi: int) -> bool:
    """The `}` on `hi` returns the depth to `lo`'s level, never below it."""
    depth = 0
    for number in range(lo, hi + 1):
        code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code_part(lines[number - 1]))
        code = re.sub(r"'(?:\\.|[^'\\])'", "''", code)
        for char in code:
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth < 0:
                    return False
    return depth == 0 and code_part(lines[hi - 1]).strip().startswith("}")


def needle_verdict(lines: list[str], lo: int, number: int, end: str,
                   needle: str) -> str | None:
    """None when `needle` holds line `number` (an `end` of the part at `lo`)."""
    if needle == "}":
        if end != "hi":
            return "cite-needle-brace-start"
        return None if brace_close_ok(lines, lo, number) else "cite-needle-brace-unclosed"
    code = code_part(lines[number - 1])
    if not needle_on(code, needle):
        if needle_on(lines[number - 1], needle):
            return "cite-needle-in-comment"
        return "cite-needle-off-line"
    declared = declaration_of(code)
    if declared and not needle_on(needle, "impl" if declared.startswith("impl") else declared):
        return "cite-needle-not-declaration"
    return None


def sink_parts(sink: list, crate: str) -> list[tuple]:
    """One key per cited part: (doc, line, head, occ, part) + target.

    `doc` is crate-relative (`CALLERS.md`), as in the inventory; `head`
    is the cite's file part (`src/a.rs`, or empty for a continuation),
    `occ` its occurrence among same-head cites on the line. Each entry
    also carries the cite's current span for display and rewriting.
    """
    parts = []
    for rel, no, span, resolved, ranges, occ in sink:
        doc = os.path.relpath(rel, crate)
        head = span.rpartition(":")[0]
        for part, (lo, hi) in enumerate(ranges):
            parts.append(((doc, no, head, occ, part), resolved, lo, hi, span))
    return parts


def endpoints(parts: list[tuple]) -> list[tuple]:
    """One entry per cited number: (key + (end,), resolved, line, lo, span)."""
    out = []
    for key, resolved, lo, hi, span in parts:
        out.append((key + ("lo",), resolved, lo, lo, span))
        if hi != lo:
            out.append((key + ("hi",), resolved, hi, lo, span))
    return out


def load_needles(path: str) -> tuple[list[tuple], list[str]]:
    """Parse `cites.tsv`: ([(key, needle)], failures)."""
    rows: list[tuple] = []
    failures: list[str] = []
    if not os.path.isfile(path):
        return rows, [f"cite-fail\t{path}\t-\tcite-needles-missing-file"]
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle.read().splitlines(), 1):
            if not line or line.startswith("#"):
                continue
            cells = line.split("\t")
            if (
                len(cells) != 7
                or not cells[1].isdigit()
                or not cells[3].isdigit()
                or not cells[4].isdigit()
                or cells[5] not in ENDS
            ):
                failures.append(f"cite-fail\t{path}:{number}\t-\tcite-needle-malformed")
                continue
            doc, no, span, occ, part, end, needle = cells
            key = (doc, int(no), span.rpartition(":")[0], int(occ), int(part), end)
            if not needle.strip():
                failures.append(f"cite-fail\t{doc}:{no}\t`{span}`\tcite-needle-empty")
                continue
            if (BARE_NEEDLE.fullmatch(needle) and len(needle) < WEAK_NEEDLE) or (
                needle != "}" and not WORD.search(needle)
            ):
                failures.append(
                    f"cite-fail\t{doc}:{no}\t`{span}`\tcite-needle-weak needle={needle!r}"
                )
                continue
            rows.append((key, needle))
    return rows, failures


def lines_of(lens: dict[str, list[str]], root: str, path: str) -> list[str]:
    if path not in lens:
        with open(os.path.join(root, path), encoding="utf-8") as handle:
            lens[path] = handle.read().splitlines()
    return lens[path]


def needle_failures(
    parts: list[tuple], rows: list[tuple], lens: dict[str, list[str]], root: str
) -> list[str]:
    """Closure both ways, then every cited number against its needle."""
    failures: list[str] = []
    table: dict[tuple, str] = {}
    for key, needle in rows:
        if key in table:
            failures.append(f"cite-fail\t{key[0]}:{key[1]}\t`{key[2]}`\tcite-needle-duplicate")
        table[key] = needle
    seen: set[tuple] = set()
    for key, resolved, number, lo, span in endpoints(parts):
        seen.add(key)
        needle = table.get(key)
        if needle is None:
            failures.append(
                f"cite-fail\t{key[0]}:{key[1]}\t`{span}`\tcite-needle-missing"
                f" part={key[4]} end={key[5]}"
            )
            continue
        verdict = needle_verdict(lines_of(lens, root, resolved), lo, number, key[5], needle)
        if verdict:
            failures.append(
                f"cite-fail\t{key[0]}:{key[1]}\t`{span}`\t{verdict}"
                f" part={key[4]} end={key[5]} line={number} needle={needle!r}"
            )
    for key in table:
        if key not in seen:
            failures.append(
                f"cite-fail\t{key[0]}:{key[1]}\t`{key[2]}`\tcite-needle-stale part={key[4]}"
            )
    return failures


def footer_failures(root: str, crate: str, docs: tuple, parts: list[tuple],
                    rows: list[tuple]) -> list[str]:
    """A footer-named declaration cited on its row needs a declaration needle."""
    table = dict(rows)
    failures: list[str] = []
    by_line: dict[tuple, list[tuple]] = {}
    for key, resolved, number, _, _ in endpoints(parts):
        if key in table:
            by_line.setdefault((key[0], key[1]), []).append((resolved, table[key]))
    for doc in docs:
        with open(os.path.join(root, crate, doc), encoding="utf-8") as handle:
            text = handle.read().splitlines()
        for no, line in enumerate(text, 1):
            for match in FOOTER_DECL.finditer(line.partition("Sites:")[2]):
                path, kind, name = match.group(1), match.group(2), match.group(3) or match.group(4)
                cited = [n for r, n in by_line.get((doc, no), []) if r == path and needle_on(n, name)]
                if cited and not any(declares(n, name) for n in cited):
                    failures.append(
                        f"cite-fail\t{doc}:{no}\t`{path}`\tcite-footer-declaration-uncited"
                        f" item={(kind + ' ') if kind else ''}{name}"
                    )
    return failures


def write_needles(path: str, parts: list[tuple], rows: list[tuple]) -> None:
    """Write the inventory in doc order with the docs' current spans."""
    keyed = dict(rows)
    lines = [NEEDLE_HEADER]
    for (doc, no, head, occ, part, end), *_, span in endpoints(parts):
        needle = keyed[(doc, no, head, occ, part, end)]
        lines.append(f"{doc}\t{no}\t{span}\t{occ}\t{part}\t{end}\t{needle}")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def rekey(keys: list[tuple], rows: list[tuple]) -> list[tuple] | None:
    """Re-key rows to the docs' current lines when only lines moved.

    Per doc, the ordered (head, occ, part, end) sequences must be equal; a
    changed file part or an added/removed cite is not a re-key (None).
    """
    if [k[:1] + k[2:] for k in keys] != [k[:1] + k[2:] for k, _ in rows]:
        return None
    return [(key, needle) for key, (_, needle) in zip(keys, rows)]


def relocate(lines: list[str], ok, guess: int, low: int = 1) -> int | None:
    """Nearest line at or after `low` passing `ok`; None on a tie or none."""
    hits = [n for n in range(low, len(lines) + 1) if ok(n)]
    if not hits:
        return None
    best = min(abs(n - guess) for n in hits)
    nearest = [n for n in hits if abs(n - guess) == best]
    return nearest[0] if len(nearest) == 1 else None


def respell(spec: str, moves: dict[int, tuple[int, int]]) -> str:
    """Rewrite moved parts of `N`, `N-M`, `N/M/...` keeping the shape."""
    out = []
    index = 0
    for part in spec.split("/"):
        if part == "...":
            out.append(part)
            continue
        if index in moves:
            lo, hi = moves[index]
            part = f"{lo}-{hi}" if "-" in part else f"{lo}"
        out.append(part)
        index += 1
    return "/".join(out)


def declare_needles(parts: list[tuple], rows: list[tuple], lens: dict,
                    root: str) -> tuple[list[tuple], list[str]]:
    """Give a bare needle on its declaration line the declaration shape."""
    at = {key: (resolved, number) for key, resolved, number, _, _ in endpoints(parts)}
    out, report = [], []
    for key, needle in rows:
        if key in at and needle != "}":
            resolved, number = at[key]
            code = code_part(lines_of(lens, root, resolved)[number - 1])
            shaped = declaration_of(code) if needle_on(code, needle) else None
            if shaped and not needle_on(needle, "impl" if shaped.startswith("impl") else shaped):
                report.append(f"fix-declared\t{key[0]}:{key[1]}\t`{key[2]}`\t{needle!r} -> {shaped!r}")
                needle = shaped
        out.append((key, needle))
    return out, report


def fix_docs(root: str, crate: str, sink: list, rows: list[tuple],
             lens: dict[str, list[str]], span_re, cite_re, cont_re) -> tuple[list[tuple], list[str]]:
    """Move drifted numbers to their needles; returns (rows, report)."""
    report: list[str] = []
    parts = sink_parts(sink, crate)
    keyed = dict(rows)
    moves: dict[tuple, dict[int, tuple[int, int]]] = {}
    spans: dict[tuple, str] = {}
    for key, resolved, lo, hi, span in parts:
        spans[key[:4]] = span
        start, end = keyed.get(key + ("lo",)), keyed.get(key + ("hi",))
        if start is None or (hi != lo and end is None):
            continue
        lines = lines_of(lens, root, resolved)
        new_lo = lo
        if needle_verdict(lines, lo, lo, "lo", start) not in (None, "cite-needle-not-declaration"):
            new_lo = relocate(lines, lambda n: needle_on(code_part(lines[n - 1]), start), lo)
            if new_lo is None:
                report.append(f"fix-refused\t{key[0]}:{key[1]}\t`{span}`\tpart={key[4]} needle={start!r}")
                continue
        new_hi = new_lo
        if hi != lo:
            guess = hi + new_lo - lo
            new_hi = guess
            if guess > len(lines) or needle_verdict(lines, new_lo, guess, "hi", end):
                new_hi = relocate(
                    lines, lambda n: not needle_verdict(lines, new_lo, n, "hi", end),
                    guess, new_lo + 1)
            if new_hi is None:
                report.append(f"fix-refused\t{key[0]}:{key[1]}\t`{span}`\tpart={key[4]} end needle={end!r}")
                continue
        if (new_lo, new_hi) != (lo, hi):
            moves.setdefault(key[:4], {})[key[4]] = (new_lo, new_hi)
            report.append(f"fix-moved\t{key[0]}:{key[1]}\t`{span}`\tpart={key[4]} {lo}-{hi}->{new_lo}-{new_hi}")
    for (doc, no, head, occ), part_moves in moves.items():
        path = os.path.join(root, crate, doc)
        with open(path, encoding="utf-8") as handle:
            text = handle.read().split("\n")
        line = text[no - 1]
        span = spans[(doc, no, head, occ)]
        new_span = f"{head}:{respell(span.rpartition(':')[2], part_moves)}"
        seen = 0
        for match in span_re.finditer(line):
            inner = match.group(1)
            if (cite_re.fullmatch(inner) or cont_re.fullmatch(inner)) and inner.rpartition(":")[0] == head:
                seen += 1
                if seen == occ:
                    assert inner == span, (doc, no, inner, span)
                    line = line[: match.start(1)] + new_span + line[match.end(1):]
                    break
        else:
            raise AssertionError((doc, no, head, occ))
        text[no - 1] = line
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(text))
    return rows, report
