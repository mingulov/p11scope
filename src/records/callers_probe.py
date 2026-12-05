# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Compiler-driven caller inventory for the `records` beside module.

Method: rename every mirrored old item to a unique probe name, rewrite
all imports that resolve to it (so broken imports cannot suppress
use-site errors), keep same-file impl headers resolving, then ask
rustc. Every error at a line mentioning a mirrored bare ident names a
caller (rustc resolved it there); method calls are attributed through
rustc's own E0599 (type, method) pair. Mentions in code rustc never
checks (platform-off cfg regions, doctests and doc comments, uninvoked
macro bodies, files unreachable from any compiled target) become typed
`R` refusal rows. Anything else refuses with a typed reason instead of
guessing.

Row format: `path:line:tag:item[:extra]`. `U` marks proven uses,
`R` marks refused sites with `reason=...` extra.
"""

import argparse
import bisect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

IDENT = r"[A-Za-z_][A-Za-z0-9_]*"


class Refusal(Exception):
    """Typed refusal: the probe cannot proceed soundly."""

    def __init__(self, reason, detail=""):
        super().__init__(f"REFUSAL {reason} {detail}".rstrip())
        self.reason = reason
        self.detail = detail


def probe_name(ident, index):
    return f"{ident}__probe{index}XQ"


# ---------------------------------------------------------------------------
# Use-statement parsing (verbatim from the retired resolver).
# ---------------------------------------------------------------------------

USE_RE = re.compile(r"(?:pub\b(?:\s*\([^)]*\))?\s*)?(?<!#)\buse\s+([^;]+);")


def split_top_commas(text):
    """Split on commas outside (), [], {} and <>."""
    parts, current, stack = [], [], []
    pairs = {")": "(", "]": "[", "}": "{", ">": "<"}
    for char in text:
        if char in "(<[{":
            stack.append(char)
            current.append(char)
        elif char in ")>]}":
            if stack and stack[-1] == pairs[char]:
                stack.pop()
            current.append(char)
        elif char == "," and not stack:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def split_use_group(text):
    """Parse `a::{b, c as d, e::{f}}` into (prefix_segments, entries)."""
    text = text.strip()
    if "{" not in text:
        segments = [seg.strip() for seg in text.split("::")]
        if segments and segments[-1] == "*":
            return segments[:-1], [(segments, None)]
        if " as " in segments[-1]:
            name, alias = (part.strip() for part in segments[-1].split(" as "))
            return [], [(segments[:-1] + [name], alias)]
        return [], [(segments, None)]
    head, rest = text.split("{", 1)
    prefix = [seg.strip() for seg in head.split("::") if seg.strip()]
    depth, end = 1, None
    for index, char in enumerate(rest):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index
                break
    inner = rest[:end] if end is not None else rest
    entries = []
    for part in split_top_commas(inner):
        part = part.strip()
        if not part:
            continue
        if "{" in part:
            _, nested = split_use_group(part)
            for segments, alias in nested:
                entries.append((prefix + segments, alias))
        elif part == "*":
            entries.append((prefix + ["*"], None))
        elif " as " in part:
            name, alias = (piece.strip() for piece in part.split(" as "))
            entries.append((prefix + [name], alias))
        else:
            entries.append((prefix + part.split("::"), None))
    return [], entries


def parse_use_entries(text):
    """[(name, segments)] for every `use` item in the text."""
    entries = []
    for match in USE_RE.finditer(text):
        _, items = split_use_group(match.group(1))
        for segments, alias in items:
            if segments and segments[-1] == "*":
                entries.append(("*", segments))
                continue
            name = alias or (segments[-1] if segments else "")
            if name:
                entries.append((name, segments))
    return entries
def match_char_literal(text, i):
    r"""End offset (exclusive) of a char/byte-char literal at i, or None.

    Shapes: `'c'`, `'\e'` (single-char escape), `'\xNN'`,
    `'\u{H...}'`. Lifetimes (`'a`, `'static`) never match.
    """
    n = len(text)
    if i >= n or text[i] != "'":
        return None
    if i + 1 < n and text[i + 1] not in ("\\", "\n", "'"):
        if i + 2 < n and text[i + 2] == "'":
            return i + 3
        return None
    if i + 1 < n and text[i + 1] == "\\":
        if i + 2 >= n:
            return None
        esc = text[i + 2]
        if esc in "nrt\\0'\"":
            if i + 3 < n and text[i + 3] == "'":
                return i + 4
            return None
        if esc == "x":
            if (
                i + 5 < n
                and all(c in "0123456789abcdefABCDEF" for c in text[i + 3 : i + 5])
                and text[i + 5] == "'"
            ):
                return i + 6
            return None
        if esc == "u":
            if i + 3 >= n or text[i + 3] != "{":
                return None
            j = i + 4
            while j < n and text[j] != "}":
                if text[j] not in "0123456789abcdefABCDEF_":
                    return None
                j += 1
            if j + 1 < n and text[j] == "}" and text[j + 1] == "'":
                return j + 2
            return None
    return None


def blank_noncode(text):
    """Return (blanked, is_code) where is_code[i] tells whether offset i
    is real code (not a string, char literal, comment or attribute).
    From the retired resolver with two fixes: the `b'..'` entry
    consumes the opening quote, and char recognition covers
    `\\xNN`/`\\u{...}` escapes (else braces leak into code spans)."""
    normal, line_comment, block_comment = 0, 1, 2
    string, byte_string, raw_string = 3, 4, 5
    char_lit, byte_char = 6, 7
    state = normal
    depth = 0
    hashes = 0
    out = []
    code = []
    i, n = 0, len(text)

    def push(char, is_code):
        out.append(char if char == "\n" or is_code else " ")
        code.append(is_code)

    while i < n:
        char = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == normal:
            if char == "/" and nxt == "/":
                push(char, False)
                push(nxt, False)
                i += 2
                state = line_comment
                continue
            if char == "/" and nxt == "*":
                push(char, False)
                push(nxt, False)
                i += 2
                state = block_comment
                depth = 1
                continue
            if char == "b" and nxt == '"':
                push(char, False)
                push(nxt, False)
                i += 2
                state = byte_string
                continue
            if (
                char == "b"
                and nxt == "'"
                and match_char_literal(text, i + 1) is not None
            ):
                push(char, False)
                push(nxt, False)
                i += 2
                state = byte_char
                continue
            if char == "r" and (nxt == '"' or nxt == "#"):
                j = i + 1
                hashes = 0
                while j < n and text[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and text[j] == '"':
                    for k in range(i, j + 1):
                        push(text[k], False)
                    i = j + 1
                    state = raw_string
                    continue
                push(char, True)
                i += 1
                continue
            if char == '"':
                push(char, False)
                i += 1
                state = string
                continue
            if char == "'":
                # Char literal vs lifetime `'a`: match the full
                # literal shape `'c'`, `'\e'`, `'\xNN'`, `'\u{...}'`.
                if match_char_literal(text, i) is not None:
                    state = char_lit
                    push(char, False)
                    i += 1
                    continue
                push(char, True)
                i += 1
                continue
            push(char, True)
            i += 1
            continue
        if state == line_comment:
            if char == "\n":
                push(char, False)
                state = normal
            else:
                push(char, False)
            i += 1
            continue
        if state == block_comment:
            if char == "/" and nxt == "*":
                push(char, False)
                push(nxt, False)
                i += 2
                depth += 1
                continue
            if char == "*" and nxt == "/":
                push(char, False)
                push(nxt, False)
                i += 2
                depth -= 1
                if depth == 0:
                    state = normal
                continue
            push(char, False)
            i += 1
            continue
        if state in (string, byte_string):
            if char == "\\" and i + 1 < n:
                push(char, False)
                push(text[i + 1], False)
                i += 2
                continue
            push(char, False)
            i += 1
            if char == '"':
                state = normal
            continue
        if state == raw_string:
            if char == '"':
                j = i + 1
                count = 0
                while j < n and text[j] == "#":
                    count += 1
                    j += 1
                if count == hashes:
                    push(char, False)
                    for k in range(i + 1, j):
                        push(text[k], False)
                    i = j
                    state = normal
                    continue
            push(char, False)
            i += 1
            continue
        if state in (char_lit, byte_char):
            if char == "\\" and i + 1 < n:
                push(char, False)
                push(text[i + 1], False)
                i += 2
                continue
            push(char, False)
            i += 1
            if char == "'":
                state = normal
            continue
    return "".join(out), code


def line_starts(text):
    starts, i = [0], 0
    while True:
        i = text.find("\n", i)
        if i < 0:
            return starts
        starts.append(i + 1)
        i += 1


def line_of(offsets, pos):
    """1-based line number for offset pos given line-start offsets."""
    return bisect.bisect_right(offsets, pos)


def find_matching_brace(text, open_pos):
    depth, i = 0, open_pos
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


# ---------------------------------------------------------------------------
# MIRRORS + markers
# ---------------------------------------------------------------------------

def parse_mirrors(path):
    """[(old_file, item)] for `live = true` rows, in file order."""
    rows = []
    old_file, item, live = None, None, False
    with open(path) as handle:
        for line in handle:
            stripped = line.strip()
            if stripped == "[[mirrors]]":
                if old_file is not None and live:
                    rows.append((old_file, item))
                old_file, item, live = None, None, False
                continue
            match = re.match(r'old_file = "(.*)"', stripped)
            if match:
                old_file = match.group(1)
            match = re.match(r'item = "(.*)"', stripped)
            if match:
                item = match.group(1)
            if stripped == "live = true":
                live = True
    if old_file is not None and live:
        rows.append((old_file, item))
    if not rows:
        raise Refusal("probe-no-mirrors", f"{path} has no live rows")
    return rows


def parse_markers(path):
    """{(file, item): line} from CALLERS.md PORTED rows."""
    markers = {}
    with open(path) as handle:
        for line in handle:
            line = line.strip()
            if not line.startswith("|"):
                continue
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) != 3 or not cells[1:]:
                continue
            if not re.match(r"^PORTED\b", cells[2]):
                continue
            found = re.findall(r"`([^`]+\.rs):(\d+)`", cells[0])
            names_cell = re.sub(r"`[^`]+\.rs:\d+`", "", cells[0])
            names = []
            for span in re.findall(r"`([^`]*)`", names_cell):
                names.extend(piece.strip() for piece in span.split(","))
            if len(found) == 1 and len(names) == 1:
                markers[(found[0][0], names[0])] = int(found[0][1])
    if not markers:
        raise Refusal("probe-no-markers", f"{path} has no PORTED rows")
    return markers


# ---------------------------------------------------------------------------
# Declaration location (structural; verified, never guessed)
# ---------------------------------------------------------------------------

def locate_bare_declaration(lines, ident):
    """(line_number, kind) of the unique declaration of a bare item."""
    hits = []
    pattern = re.compile(
        r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(fn|enum|struct|const|static|type|trait)\s+"
        + re.escape(ident)
        + r"\b"
    )
    for number, line in enumerate(lines, 1):
        match = pattern.match(line)
        if match:
            hits.append((number, match.group(1)))
    if len(hits) != 1:
        raise Refusal(
            "declaration-ambiguous" if hits else "declaration-missing",
            f"{ident} has {len(hits)} declaration lines",
        )
    return hits[0]


def impl_blocks_of(text, target):
    """[(open_brace, close)] of `impl ... Target ...` blocks."""
    spans = []
    for match in re.finditer(r"(?:unsafe\s+)?impl\b", text):
        pos = match.end()
        depth_angle, head_end = 0, None
        index = pos
        while index < len(text) and text[index] != "{":
            if text[index] == "<":
                depth_angle += 1
            elif text[index] == ">":
                depth_angle -= 1
            index += 1
        if index >= len(text):
            continue
        head = text[pos:index]
        head = re.split(r"\bwhere\b", head, maxsplit=1)[0]
        if re.search(r"\b" + re.escape(target) + r"\b", head):
            if " for " in f" {head} ":
                after = head.rsplit(" for ", 1)[-1]
                if not re.search(r"\b" + re.escape(target) + r"\b", after):
                    continue
            spans.append((index, find_matching_brace(text, index)))
    return spans


def locate_method_declaration(text, scope, name):
    """Line number of `fn name` directly inside `impl Scope`."""
    hits = []
    for open_brace, close in impl_blocks_of(text, scope):
        body = text[open_brace:close]
        for match in re.finditer(r"\bfn\s+(" + re.escape(name) + r")\b", body):
            prefix = body[: match.start()]
            if prefix.count("{") - prefix.count("}") != 1:
                continue
            hits.append(text.count("\n", 0, open_brace + match.start()) + 1)
    if len(hits) != 1:
        raise Refusal(
            "declaration-ambiguous" if hits else "declaration-missing",
            f"{scope}::{name} has {len(hits)} method declarations",
        )
    return hits[0]


def declaration_visibility(line):
    """`pub`, `pub(...)`, or `private` from a declaration line."""
    stripped = line.strip()
    if stripped.startswith("pub("):
        return re.match(r"pub\(([^)]*)\)", stripped).group(0)
    if stripped.startswith("pub "):
        return "pub"
    return "private"


def replace_first_word(line, old, new):
    """Replace the first whole-word occurrence; assert one exists."""
    updated, count = re.subn(r"\b" + re.escape(old) + r"\b", new, line, count=1)
    if count != 1:
        raise Refusal("rename-apply-failed", f"{old!r} not on line: {line.strip()[:80]}")
    return updated


# ---------------------------------------------------------------------------
# Probe tree + impl machinery
# ---------------------------------------------------------------------------

def atomic_write_lines(path, lines):
    """Write lines via temp + rename (breaks hardlinks safely).

    Probe trees hardlink the pristine tree for speed; an in-place
    write would corrupt the shared inode (the real worktree).
    """
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".probe-write-")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.writelines(lines)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def make_probe_tree(root, work, tag):
    """Hardlink copy of the working tree minus .git and target/."""
    probe = os.path.join(work, f"probe-{tag}")
    shutil.rmtree(probe, ignore_errors=True)
    os.makedirs(probe)
    for entry in sorted(os.listdir(root)):
        if entry in (".git", "target"):
            continue
        source = os.path.join(root, entry)
        target = os.path.join(probe, entry)
        if os.path.isdir(source) and not os.path.islink(source):
            shutil.copytree(source, target, copy_function=os.link)
        else:
            try:
                os.link(source, target)
            except OSError:
                shutil.copy2(source, target)
    return probe


def tracked_rs_files(root):
    """Newline-exact tracked Rust paths (never whitespace-split)."""
    out = subprocess.run(
        ["git", "-C", root, "ls-files", "-z", "*.rs"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if out.returncode != 0:
        raise Refusal("probe-not-a-repo", f"git ls-files failed in {root}")
    return sorted(
        path
        for path in out.stdout.decode("utf-8", "surrogateescape").split("\0")
        if path.endswith(".rs")
    )


def walk_rs_files(root):
    """All `.rs` files under root, relative and sorted (fixtures)."""
    files = []
    for directory, _, names in os.walk(root):
        for name in sorted(names):
            if name.endswith(".rs"):
                files.append(
                    os.path.relpath(os.path.join(directory, name), root)
                )
    return sorted(files)


def split_impl_target(header):
    """Split an impl header into (trait_part_or_None, target)."""
    clipped = re.split(r"\bwhere\b", header, maxsplit=1)[0]
    depth, pos, cut = 0, 0, None
    while pos < len(clipped):
        char = clipped[pos]
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
        elif depth == 0 and re.match(r"\bfor\b", clipped[pos:]):
            after = clipped[pos + 3 :]
            if not after.startswith("<"):
                cut = pos
        pos += 1
    if cut is None:
        return None, clipped.strip()
    return clipped[:cut].strip(), clipped[cut + 3 :].strip()


def depth_zero_occurrences(text, ident):
    """Offsets of whole-word `ident` at angle-depth 0."""
    hits = []
    depth, pos = 0, 0
    while pos < len(text):
        char = text[pos]
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
        match = re.match(r"\b" + re.escape(ident) + r"\b", text[pos:])
        if match and depth == 0:
            hits.append(pos)
            pos += len(ident)
            continue
        pos += 1
    return hits


def rewrite_target_ident(target, old, new):
    """Rewrite the Self constructor in an impl target, or None."""
    hits = depth_zero_occurrences(target, old)
    if not hits:
        return None
    if len(hits) != 1:
        raise Refusal(
            "probe-exotic-impl-target", f"target {target[:80]!r} names {old} twice"
        )
    at = hits[0]
    return target[:at] + new + target[at + len(old) :]


def iter_impls(text):
    """(start, close, header, target, header_off) for line-anchored `impl`."""
    spans = []
    for match in re.finditer(r"(?:unsafe\s+)?(?:default\s+)?impl\b", text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        if text[line_start : match.start()].strip():
            continue
        pos = match.end()
        index = pos
        while index < len(text) and text[index] != "{":
            index += 1
        if index >= len(text):
            continue
        header = text[pos:index]
        _, target = split_impl_target(header)
        spans.append(
            (match.start(), find_matching_brace(text, index), header, target, pos)
        )
    return spans


def rewrite_impl_header_at(lines, text, start, header_off, header, old, new):
    """Splice the target-constructor rename into a single-line header."""
    _, target = split_impl_target(header)
    hits = depth_zero_occurrences(target, old)
    if len(hits) != 1:
        raise Refusal(
            "probe-exotic-impl-target", f"target {target[:80]!r} vs {old}"
        )
    header_end = text.index("{", start)
    if text[start:header_end].count("\n"):
        raise Refusal(
            "probe-header-multiline", f"impl {old} header spans lines"
        )
    at = header.rfind(target)
    if at < 0:
        raise Refusal("probe-header-splice", f"target not in header: {old}")
    absolute = header_off + at + hits[0]
    header_line = text.count("\n", 0, start) + 1
    line_off = sum(len(line) for line in lines[: header_line - 1])
    column = absolute - line_off
    line_text = lines[header_line - 1]
    if line_text[column : column + len(old)] != old:
        raise Refusal("probe-header-splice", f"splice missed {old}")
    lines[header_line - 1] = (
        line_text[:column] + new + line_text[column + len(old) :]
    )
    return header_line


def inline_mod_spans(text):
    """[(name, open, close)] for every inline `mod name {`."""
    spans = []
    for match in re.finditer(r"\bmod\s+(" + IDENT + r")\s*\{", text):
        open_brace = match.end() - 1
        close = find_matching_brace(text, open_brace)
        spans.append((match.group(1), open_brace, close))
    spans.sort(key=lambda entry: entry[1])
    return spans


def module_path_at(text, pos, spans=None):
    """Tuple of enclosing `mod name` spans for offset pos."""
    if spans is None:
        spans = inline_mod_spans(text)
    path = [entry for entry in spans if entry[1] < pos < entry[2]]
    path.sort(key=lambda entry: entry[1])
    return tuple(path)


def find_local_type_decls(blanked_lines, ident):
    """[line] of top-shape `enum|struct|union Ident` declarations."""
    pattern = re.compile(
        r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(enum|struct|union)\s+"
        + re.escape(ident)
        + r"\b"
    )
    return [
        number
        for number, line in enumerate(blanked_lines, 1)
        if pattern.match(line)
    ]


def macro_def_spans(text):
    """(name, start_line, end_line) for `macro_rules!` definitions."""
    spans = []
    for match in re.finditer(r"macro_rules!\s*(" + IDENT + r")\s*\{", text):
        open_brace = match.end() - 1
        close = find_matching_brace(text, open_brace)
        spans.append(
            (
                match.group(1),
                text.count("\n", 0, match.start()) + 1,
                text.count("\n", 0, close) + 1,
            )
        )
    return spans


def macro_invoked(probe, files, name):
    """True when `name!` appears in code anywhere in the tree."""
    pattern = re.compile(r"\b" + re.escape(name) + r"\s*!")
    for path in files:
        full = os.path.join(probe, path)
        try:
            with open(full) as handle:
                text = handle.read()
        except OSError:
            continue
        blanked, _ = blank_noncode(text)
        if pattern.search(blanked):
            return True
    return False


def apply_item_renames(probe, mirrors, markers, methods_only=False):
    """Rename mirrored declarations (+ same-file impl headers).

    Returns (applied, kinds): applied is [(old_file, line, item,
    probe, kind)], kinds maps bare items to declaration kinds.
    With methods_only, bare items are skipped (run B).
    """
    applied = []
    kinds = {}
    renamed = {}
    for index, (old_file, item) in enumerate(mirrors):
        path = os.path.join(probe, old_file)
        try:
            with open(path) as handle:
                lines = handle.read().splitlines(keepends=True)
        except OSError:
            raise Refusal("rename-file-missing", old_file)
        text = "".join(lines)
        blanked, _ = blank_noncode(text)
        blanked_lines = blanked.splitlines(keepends=True)
        if "::" in item:
            scope, name = item.rsplit("::", 1)
            scope_now = renamed.get((old_file, scope), scope)
            line = locate_method_declaration(blanked, scope_now, name)
            new = probe_name(name, index)
            lines[line - 1] = replace_first_word(lines[line - 1], name, new)
            found = [(line, "method")]
        else:
            if methods_only:
                continue
            line, kind = locate_bare_declaration(blanked_lines, item)
            new = probe_name(item, index)
            lines[line - 1] = replace_first_word(lines[line - 1], item, new)
            found = [(line, kind)]
            kinds[item] = kind
            renamed[(old_file, item)] = new
            # Refresh: the longer probe name shifted later offsets.
            text = "".join(lines)
            blanked, _ = blank_noncode(text)
            if kind in ("enum", "struct", "union"):
                while True:
                    progressed = False
                    for start, close, header, target, header_off in iter_impls(
                        blanked
                    ):
                        _ = close
                        if rewrite_target_ident(target, item, new) is None:
                            continue
                        # Skip headers already carrying the probe name.
                        header_line = text.count("\n", 0, start) + 1
                        if new in lines[header_line - 1]:
                            continue
                        rewrite_impl_header_at(
                            lines, text, start, header_off, header, item, new
                        )
                        found.append((header_line, "impl-header"))
                        progressed = True
                        break
                    if not progressed:
                        break
                    text = "".join(lines)
                    blanked, _ = blank_noncode(text)
        key = (old_file, item)
        if key not in markers:
            raise Refusal("marker-missing", f"{old_file} {item}")
        if markers[key] != found[0][0]:
            raise Refusal(
                "marker-drift",
                f"{item}: marker {old_file}:{markers[key]} vs "
                f"located {old_file}:{found[0][0]}",
            )
        atomic_write_lines(path, lines)
        applied.append((old_file, found[0][0], item, new, found[0][1]))
    return applied, kinds


def classify_impl_candidates(probe, files, mirrors, kinds, applied):
    """Verify or rewrite every impl header naming a renamed type.

    Returns [(file, line, item, verdict)] with verdict in
    {same-file, twin, true-impl}.
    """
    probe_of = {
        item: new for _, _, item, new, _ in applied if "::" not in item
    }
    decl_file = {item: file for file, item in mirrors if "::" not in item}
    verdicts = []
    for path in files:
        full = os.path.join(probe, path)
        try:
            with open(full) as handle:
                lines = handle.read().splitlines(keepends=True)
        except OSError:
            continue
        text = "".join(lines)
        blanked, _ = blank_noncode(text)
        blanked_lines = blanked.splitlines(keepends=True)
        macro_spans = macro_def_spans(blanked)
        starts = line_starts(blanked)
        decl_cache = {}
        dirty = False
        for start, close, header, target, header_off in iter_impls(blanked):
            _ = (close, header_off)
            for item, new in probe_of.items():
                if kinds.get(item) not in ("enum", "struct", "union"):
                    continue
                if item not in header:
                    continue
                old_hit = rewrite_target_ident(target, item, item) is not None
                new_hit = depth_zero_occurrences(target, new)
                if not old_hit and not new_hit:
                    continue
                header_line = line_of(starts, start)
                if path == decl_file[item]:
                    if not new_hit or old_hit:
                        raise Refusal(
                            "probe-header-unrewritten",
                            f"{path}:{header_line} impl {item}",
                        )
                    verdicts.append((path, header_line, item, "same-file"))
                    continue
                if new_hit:
                    raise Refusal(
                        "probe-name-leak",
                        f"{path}:{header_line} impl {item}",
                    )
                in_macro = None
                for macro_name, first, last in macro_spans:
                    if first <= header_line <= last:
                        in_macro = macro_name
                        break
                if in_macro is not None:
                    if macro_invoked(probe, files, in_macro):
                        raise Refusal(
                            "probe-macro-impl-candidate",
                            f"{path}:{header_line} impl {item}",
                        )
                    continue
                if item not in decl_cache:
                    decl_cache[item] = find_local_type_decls(
                        blanked_lines, item
                    )
                scope = module_path_at(blanked, start)
                same_scope = [
                    number
                    for number in decl_cache[item]
                    if module_path_at(
                        blanked,
                        sum(len(line) for line in blanked_lines[: number - 1]),
                    )
                    == scope
                ]
                if len(same_scope) == 1:
                    verdicts.append((path, header_line, item, "twin"))
                elif same_scope:
                    raise Refusal(
                        "probe-ambiguous-local-decl",
                        f"{path}:{header_line} impl {item}",
                    )
                elif decl_cache[item]:
                    raise Refusal(
                        "probe-shadowed-impl-candidate",
                        f"{path}:{header_line} impl {item}",
                    )
                else:
                    rewrite_impl_header_at(
                        lines, text, start, header_off, header, item, new
                    )
                    dirty = True
                    verdicts.append((path, header_line, item, "true-impl"))
        if dirty:
            atomic_write_lines(full, lines)
    return verdicts


# ---------------------------------------------------------------------------
# Cargo metadata: roots, features, dep edges
# ---------------------------------------------------------------------------

def cargo_prefix(p11_lock):
    """Command prefix: p11-lock wrapped when present, else direct."""
    base = ["mise", "exec", "--", "./scripts/cargo.sh", "+1.99.1"]
    if p11_lock and os.path.isfile(p11_lock) and os.access(p11_lock, os.X_OK):
        return [p11_lock] + base
    return base


def cargo_metadata(root, cargo):
    """Parsed `cargo metadata --no-deps` for the host workspace.

    Waits as long as the build queue needs (no timeout): waiting
    is expected and is not a failure.
    """
    try:
        proc = subprocess.run(
            cargo + ["metadata", "--format-version", "1", "--no-deps"],
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
            timeout=None,
        )
    except subprocess.TimeoutExpired:
        raise Refusal("probe-metadata-timeout", root)
    if proc.returncode != 0:
        raise Refusal("probe-metadata-failed", f"exit {proc.returncode}")
    try:
        return json.loads(proc.stdout)
    except ValueError:
        raise Refusal("probe-metadata-unparseable", root)


def workspace_roots(metadata, root):
    """[(crate_name, kind, rel_path)] for every compiled target."""
    roots = []
    for package in metadata.get("packages", []):
        for target in package.get("targets", []):
            kinds = set(target.get("kind", []))
            if not kinds & {"lib", "bin", "test", "example", "bench"}:
                continue
            src = target["src_path"]
            rel = os.path.relpath(src, root)
            roots.append((target["name"], sorted(kinds)[0], rel))
    if not roots:
        raise Refusal("probe-no-targets", root)
    return sorted(set(roots))


def package_deps(metadata):
    """{package_name: {dep_name}} for host-workspace packages."""
    deps = {}
    for package in metadata.get("packages", []):
        deps[package["name"]] = {
            dep["name"] for dep in package.get("dependencies", [])
        }
    return deps


def target_dep_edges(metadata):
    """{target_name: {lib_target_names}} it can `use` by crate name."""
    pkg_of_target = {}
    lib_of_pkg = {}
    for package in metadata.get("packages", []):
        for target in package.get("targets", []):
            pkg_of_target[target["name"]] = package["name"]
            if "lib" in target.get("kind", []):
                lib_of_pkg[package["name"]] = target["name"]
    pkg_deps = package_deps(metadata)
    edges = {}
    for target, pkg in pkg_of_target.items():
        edges[target] = {
            lib_of_pkg[dep]
            for dep in pkg_deps.get(pkg, set())
            if dep in lib_of_pkg
        }
        # Bins, examples, tests and benches link their own lib.
        if pkg in lib_of_pkg:
            edges[target].add(lib_of_pkg[pkg])
    return edges


# ---------------------------------------------------------------------------
# Cfg evaluation: host target, features, build-script decisions
# ---------------------------------------------------------------------------

ARCH_WIDTH = {
    "x86_64": "64",
    "aarch64": "64",
    "x86": "32",
    "arm": "32",
    "aarch32": "32",
    "riscv64": "64",
    "riscv32": "32",
    "powerpc64": "64",
    "s390x": "64",
    "mips64": "64",
    "sparc64": "64",
}


def rustc_host_target():
    """(arch, os, env) from `rustc -vV` (host property)."""
    try:
        proc = subprocess.run(
            ["mise", "exec", "--", "rustc", "-vV"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise Refusal("probe-no-rustc", "rustc -vV failed")
    host = None
    for line in proc.stdout.splitlines():
        if line.startswith("host:"):
            host = line.split(":", 1)[1].strip()
    if not host:
        raise Refusal("probe-no-target", "no host line in rustc -vV")
    parts = host.split("-")
    if len(parts) < 3:
        raise Refusal("probe-no-target", f"unparseable host {host}")
    arch, os_name, env = parts[0], parts[2], parts[3] if len(parts) > 3 else ""
    if arch == "bpfeb":
        arch = "bpf"
    elif arch == "bpfel":
        arch = "bpf"
    return arch, os_name, env


def build_script_cfgs(work, package):
    """Custom cfgs the package's build script(s) actually set.

    Parsed from the build output files in the shared inventory
    target dir: ground truth of what the compiler saw.
    """
    found = set()
    prefix = package + "-"
    target_dir = os.path.join(work, "target")
    for build_dir, _, files in os.walk(target_dir):
        if os.path.basename(os.path.dirname(build_dir)) != "build":
            continue
        if not os.path.basename(build_dir).startswith(prefix):
            continue
        if "output" not in files:
            continue
        try:
            with open(os.path.join(build_dir, "output")) as handle:
                text = handle.read()
        except OSError:
            continue
        for match in re.finditer(r"cargo:rustc-cfg=([A-Za-z_][A-Za-z0-9_]*)", text):
            found.add(match.group(1))
        for match in re.finditer(
            r"cargo:rustc-cfg=([A-Za-z_][A-Za-z0-9_]*)=\"([^\"]*)\"", text
        ):
            found.add(f"{match.group(1)}={match.group(2)}")
    return found


def rustflags_cfgs(env=None):
    """Custom --cfg flags from RUSTFLAGS (repo env + process env)."""
    import shlex

    if env is None:
        env = os.environ
    found = set()
    try:
        tokens = shlex.split(env.get("RUSTFLAGS", ""))
    except ValueError:
        raise Refusal("probe-bad-rustflags", "RUSTFLAGS does not parse")
    index = 0
    while index < len(tokens):
        token = tokens[index]
        name = None
        if token == "--cfg" and index + 1 < len(tokens):
            name = tokens[index + 1]
            index += 1
        elif token.startswith("--cfg"):
            rest = token[len("--cfg"):]
            if rest.startswith("="):
                name = rest[1:]
        index += 1
        if name:
            match = re.match(
                r"([A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*\"([^\"]*)\")?$",
                name.strip(),
            )
            if match:
                if match.group(2) is None:
                    found.add(match.group(1))
                else:
                    found.add(f"{match.group(1)}={match.group(2)}")
    return found


class CfgAtoms:
    """Evaluates cfg predicates per checked config and package.

    configs is [{package: {features}}], one entry per checked
    cargo config. A predicate is off only when false under EVERY
    config (evaluated concretely per config, so `not(feature)`
    works); on when true under ANY; otherwise unknown (refuses
    when a mirrored ident is mentioned). Target atoms follow the
    check host, custom atoms follow the build-script outputs +
    RUSTFLAGS. Features are per-package: a feature name set only
    exists where its package defines it.
    """

    def __init__(self, arch, os_name, env, configs, customs):
        self.arch = arch
        self.os_name = os_name
        self.env = env
        self.width = ARCH_WIDTH.get(arch)
        if self.width is None:
            raise Refusal("probe-unknown-arch", arch)
        if not configs:
            raise Refusal("probe-no-configs", "empty config list")
        self.configs = configs
        self.customs = set(customs)

    def atom_in(self, key, value, features):
        if key == "test":
            return True
        if key == "debug_assertions":
            return True
        if key == "unix":
            return self.os_name in ("linux", "macos", "ios", "freebsd")
        if key == "windows":
            return self.os_name == "windows"
        if value is None:
            if key in self.customs:
                return True
            if key in ("docsrs", "miri", "coverage", "cargo-clippy"):
                return None
            # A bare custom cfg never set by build scripts or
            # flags is off in every checked config.
            return False
        if key == "feature":
            return value in features
        if key == "target_arch":
            return value == self.arch
        if key == "target_os":
            return value == self.os_name
        if key == "target_env":
            return value == self.env
        if key == "target_family":
            families = {
                "linux": "unix",
                "macos": "unix",
                "ios": "unix",
                "windows": "windows",
            }
            return families.get(self.os_name) == value
        if key == "target_pointer_width":
            return value == self.width
        if key == "target_endian":
            big = {"s390x", "sparc64", "mips64", "powerpc64"}
            return (self.arch in big) == (value == "big")
        pair = f"{key}={value}"
        if pair in self.customs:
            return True
        return None

    def evaluate_in(self, predicate, features):
        """True/False/None under one config's feature set."""
        predicate = predicate.strip()
        for combinator in ("all", "any", "not"):
            prefix = combinator + "("
            if predicate.startswith(prefix) and predicate.endswith(")"):
                inner = predicate[len(prefix) : -1]
                parts = split_top_commas(inner)
                values = [self.evaluate_in(part, features) for part in parts]
                if combinator == "all":
                    if False in values:
                        return False
                    if None in values:
                        return None
                    return True
                if combinator == "any":
                    if True in values:
                        return True
                    if None in values:
                        return None
                    return False
                if len(values) != 1:
                    raise Refusal("probe-bad-cfg", predicate[:80])
                if values[0] is None:
                    return None
                return not values[0]
        match = re.match(
            r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*\"([^\"]*)\")?$", predicate
        )
        if not match:
            raise Refusal("probe-bad-cfg", predicate[:80])
        return self.atom_in(match.group(1), match.group(2), features)

    def evaluate(self, predicate, package):
        """True/False/None across all checked configs."""
        values = [
            self.evaluate_in(predicate, config.get(package, set()))
            for config in self.configs
        ]
        if all(value is False for value in values):
            return False
        if any(value is True for value in values):
            return True
        return None


def package_prefixes(metadata, root):
    """[(package, rel_dir)] for host-workspace packages."""
    prefixes = []
    for package in metadata.get("packages", []):
        manifest = package.get("manifest_path", "")
        try:
            rel = os.path.relpath(os.path.dirname(manifest), root)
        except ValueError:
            continue
        prefixes.append((package["name"], "" if rel == "." else rel))
    prefixes.sort(key=lambda entry: -len(entry[1]))
    return prefixes


def package_of(path, prefixes):
    """Package owning a repo-relative path (longest prefix wins)."""
    for package, prefix in prefixes:
        if not prefix or path == prefix or path.startswith(prefix + os.sep):
            return package
    return None


def cfg_attr_spans(blanked):
    """[(predicate, attr_start, attr_end)] for `#[cfg(...)]` attrs.

    Balanced matching over blanked text (multi-line safe). Reads
    predicates from the blanked text: string contents are spaces
    there, so callers must re-read values from the original.
    """
    spans = []
    for match in re.finditer(r"#\[\s*cfg\s*\(", blanked):
        depth, pos = 1, match.end()
        while pos < len(blanked) and depth:
            if blanked[pos] == "(":
                depth += 1
            elif blanked[pos] == ")":
                depth -= 1
            pos += 1
        if depth:
            continue
        close = blanked.find("]", pos)
        if close < 0:
            continue
        spans.append((match.end(), pos - 1, close + 1))
    return spans


def cfg_predicate_text(text, start, end):
    """The predicate source between the parens (original text)."""
    return text[start:end]


def attach_item_span(blanked, starts, attr_end):
    """(start_line, end_line) of the item following an attribute.

    Skips sibling attributes, doc comments and visibility, then
    brace-matches block items or takes the single following line.
    """
    pos = attr_end
    while True:
        while pos < len(blanked) and blanked[pos] in " \t\n\r":
            pos += 1
        if blanked.startswith("#[", pos):
            depth, pos = 0, pos + 1
            while pos < len(blanked):
                if blanked[pos] == "[":
                    depth += 1
                elif blanked[pos] == "]":
                    depth -= 1
                    if depth == 0:
                        pos += 1
                        break
                pos += 1
            continue
        if blanked.startswith("//", pos):
            end = blanked.find("\n", pos)
            pos = len(blanked) if end < 0 else end + 1
            continue
        break
    item = re.match(
        r"(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?(?:async\s+)?"
        r"(fn|struct|enum|union|trait|impl|mod|const|static|type|use|extern)\b",
        blanked[pos:],
    )
    start_line = line_of(starts, pos)
    if not item:
        return start_line, start_line
    rest = blanked[pos:]
    brace = rest.find("{", item.end())
    semi = rest.find(";", item.end())
    if brace >= 0 and (semi < 0 or brace < semi):
        close = find_matching_brace(blanked, pos + brace)
        return start_line, line_of(starts, close - 1)
    if semi >= 0:
        return start_line, line_of(starts, pos + semi)
    return start_line, start_line


def iter_cfg_regions(text, atoms, package, idents):
    """[(predicate, start, end)] for off cfg regions.

    Refuses unknown predicates that mention a mirrored ident.
    """
    blanked, _ = blank_noncode(text)
    lines = text.splitlines()
    starts = line_starts(blanked)
    regions = []
    for pred_start, pred_end, attr_end in cfg_attr_spans(blanked):
        predicate = cfg_predicate_text(text, pred_start, pred_end)
        value = atoms.evaluate(predicate, package)
        start, end = attach_item_span(blanked, starts, attr_end)
        if value is False:
            regions.append((predicate.strip(), start, end))
        elif value is None:
            for number in range(start, end + 1):
                if number - 1 >= len(lines):
                    continue
                for ident in idents:
                    if re.search(r"\b" + re.escape(ident) + r"\b", lines[number - 1]):
                        raise Refusal(
                            "probe-unknown-cfg",
                            f"{predicate.strip()[:60]} mentions {ident}",
                        )
    return regions


def doctest_spans(text):
    """Line ranges inside fenced doctest blocks (incl. `/// ```)."""
    spans, fence_start = [], None
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        for prefix in ("///", "//!", "*"):
            if stripped.startswith(prefix):
                stripped = stripped[len(prefix):].strip()
                break
        if stripped.startswith("```"):
            if fence_start is None:
                fence_start = number + 1
            else:
                spans.append((fence_start, number - 1))
                fence_start = None
    return spans


def doc_mention_lines(text, idents):
    """{line: [ident]} for intra-doc LINK mentions (`[Item]`).

    Plain prose words are not links: they neither compile nor
    break at the switch, so only bracketed links are listed.
    """
    mentions = {}
    in_block = False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("/**"):
            in_block = True
        doc = in_block or stripped.startswith("///") or stripped.startswith("//!")
        if stripped.startswith("/*!"):
            doc = True
            in_block = True
        if "*/" in stripped:
            in_block = False
        if not doc:
            continue
        links = " ".join(re.findall(r"\[[^\]]*\]", line))
        if not links:
            continue
        for ident in idents:
            if re.search(r"\b" + re.escape(ident) + r"\b", links):
                mentions.setdefault(number, []).append(ident)
    return mentions


def scan_refusals(root, files, idents, atoms, prefixes):
    """Typed refusal rows for mentions in code rustc never checks."""
    rows = []
    invocations = {}
    bodies = {}
    for path in files:
        try:
            with open(os.path.join(root, path)) as handle:
                text = handle.read()
        except OSError:
            continue
        bodies[path] = text
        blanked, _ = blank_noncode(text)
        for match in re.finditer(r"\b(" + IDENT + r")!", blanked):
            invocations.setdefault(match.group(1), []).append(
                (path, match.start())
            )
    for path, text in bodies.items():
        lines = text.splitlines()
        blanked, _ = blank_noncode(text)
        blanked_lines = blanked.splitlines()
        doctests = doctest_spans(text)
        package = package_of(path, prefixes)
        regions = [
            (start, end, f"cfg-off:{cfg}")
            for cfg, start, end in iter_cfg_regions(text, atoms, package, idents)
        ]
        regions += [(start, end, "doctest") for start, end in doctests]
        for name, start, end in macro_def_spans(blanked):
            base = sum(len(line) + 1 for line in lines[: start - 1])
            close = sum(len(line) + 1 for line in lines[:end])
            if not any(
                caller != path or not (base <= pos < close)
                for caller, pos in invocations.get(name, [])
            ):
                regions.append((start, end, f"macro-unexpanded:{name}"))
        if regions:
            doctest_lines = {
                number
                for start, end in doctests
                for number in range(start, end + 1)
            }
            for start, end, reason in regions:
                for number in range(start, end + 1):
                    if number - 1 >= len(lines):
                        continue
                    # Doctest fences hold real code (comment text
                    # included: fences live inside comments);
                    # elsewhere only code words count.
                    if number in doctest_lines:
                        haystack = lines[number - 1]
                    else:
                        haystack = blanked_lines[number - 1]
                    for ident in sorted(
                        {
                            found
                            for found in idents
                            if re.search(
                                r"\b" + re.escape(found) + r"\b", haystack
                            )
                        }
                    ):
                        rows.append((path, number, "R", ident, reason))
        for number, found in doc_mention_lines(text, idents).items():
            if any(start <= number <= end for start, end in doctests):
                continue
            for ident in sorted(set(found)):
                rows.append((path, number, "R", ident, "doc-mention"))
    return rows


# ---------------------------------------------------------------------------
# Module graph: reachability + import resolution inputs
# ---------------------------------------------------------------------------

MOD_DECL_RE = re.compile(r"mod\s+(" + IDENT + r")\s*(;|\{)")
INCLUDE_RE = re.compile(r"include!\s*\(\s*\"([^\"]+)\"\s*\)")


def preceding_attrs(blanked, pos):
    """[(start, end)] of sibling attributes above pos (nearest last)."""
    attrs = []
    cursor = pos
    while True:
        while cursor > 0 and blanked[cursor - 1] in " \t\n\r":
            cursor -= 1
        match = re.search(
            r"(pub\s*\([^)]*\)|pub|unsafe|async)\s*$", blanked[:cursor]
        )
        if match:
            cursor -= len(match.group(0))
            while cursor > 0 and blanked[cursor - 1] in " \t\n\r":
                cursor -= 1
        if cursor == 0 or blanked[cursor - 1] != "]":
            return attrs
        depth, end = 0, cursor
        cursor -= 1
        while cursor >= 0:
            if blanked[cursor] == "]":
                depth += 1
            elif blanked[cursor] == "[":
                depth -= 1
                if depth == 0 and blanked[cursor - 1] == "#":
                    break
            cursor -= 1
        if cursor < 1:
            return attrs
        attrs.append((cursor - 1, end))
        cursor -= 1


def preceding_cfgs(blanked, original, pos):
    """[predicate] attached to the item at pos (conjunction).

    Reads offsets from the blanked text, values from the original
    (blanking erases string contents).
    """
    predicates = []
    for start, end in preceding_attrs(blanked, pos):
        attr = blanked[start:end]
        cfg = re.match(r"#\[\s*cfg\s*\((.*)\)\s*\]$", attr, re.DOTALL)
        if cfg:
            inner_start = start + cfg.start(1)
            inner_end = start + cfg.end(1)
            predicates.append(original[inner_start:inner_end])
    return predicates


def preceding_path_attr(text, blanked, pos):
    """The #[path] value attached to the item at pos, or None.

    Verbatim from the retired resolver: navigates on the blanked
    text but reads the value from the original, since blanking
    erases string contents.
    """
    cursor = pos
    while True:
        while cursor > 0 and blanked[cursor - 1] in " \t\n\r":
            cursor -= 1
        vis = re.search(r"(pub\s*\([^)]*\)|pub)\s*$", blanked[:cursor])
        if vis:
            cursor -= len(vis.group(0))
            while cursor > 0 and blanked[cursor - 1] in " \t\n\r":
                cursor -= 1
        if cursor == 0 or blanked[cursor - 1] != "]":
            return None
        depth, end = 0, cursor
        cursor -= 1
        while cursor >= 0:
            if blanked[cursor] == "]":
                depth += 1
            elif blanked[cursor] == "[":
                depth -= 1
                if depth == 0 and blanked[cursor - 1] == "#":
                    break
            cursor -= 1
        if cursor < 1:
            return None
        attr = text[cursor - 1 : end]
        match = re.match(r'#\[\s*path\s*=\s*"([^"]+)"\s*\]', attr)
        if match:
            return match.group(1)
        cursor -= 1


class ModuleGraph:
    """File -> [(crate, module path)] for reachable files.

    Roots come from cargo metadata (every compiled target). Edges
    follow `mod foo;` (sibling files or `#[path]`), and
    `include!("lit")` (tracked files only); inline `mod foo {}`
    scopes resolve per position. Edges behind all-configs-off cfgs
    are pruned. Files map to several (crate, path) pairs when
    shared (notably tests/support/).
    """

    def __init__(self, root, files, roots, atoms, prefixes=()):
        self.root = root
        self.present = set(files)
        self.atoms = atoms
        self.prefixes = list(prefixes)
        self.modmap = {}
        self.includes = {}
        texts = {}
        for path in files:
            try:
                with open(os.path.join(root, path)) as handle:
                    texts[path] = handle.read()
            except OSError:
                continue
        self.texts = texts
        self.blank_cache = {}
        self.root_files = {rel for _, _, rel in roots}
        for crate, _kind, rel in roots:
            if rel in self.present:
                self.walk(crate, rel, [])
        self.index = {}
        for path, entries in self.modmap.items():
            for crate, prefix in entries:
                self.index.setdefault((crate, tuple(prefix)), path)

    def blanked(self, path):
        if path not in self.blank_cache:
            self.blank_cache[path] = blank_noncode(self.texts[path])[0]
        return self.blank_cache[path]

    def sibling(self, mod_file, scope, name):
        directory = os.path.dirname(mod_file)
        base = os.path.basename(mod_file)
        # Children of `foo.rs` live in `foo/`; children of crate
        # roots and `mod.rs`/`lib.rs`/`main.rs` live alongside.
        # Inline scopes nest further (`mod t { mod u; }` in
        # `d/f.rs` looks in `d/f/t/u.rs`).
        if mod_file not in self.root_files and base not in (
            "mod.rs",
            "lib.rs",
            "main.rs",
        ):
            directory = os.path.join(directory, base[:-3])
        for segment in scope:
            directory = os.path.join(directory, segment)
        for candidate in (
            os.path.join(directory, name + ".rs"),
            os.path.join(directory, name, "mod.rs"),
        ):
            if candidate in self.present:
                return candidate
        return None

    def edge_on(self, predicates, package):
        """True unless a predicate is off in every checked config."""
        for predicate in predicates:
            value = self.atoms.evaluate(predicate, package)
            if value is None:
                raise Refusal(
                    "probe-unknown-cfg", f"on mod edge: {predicate[:60]}"
                )
            if value is False:
                return False
        return True

    def add_mapping(self, mod_file, crate, prefix):
        entries = self.modmap.setdefault(mod_file, [])
        if (crate, prefix) not in entries:
            entries.append((crate, list(prefix)))
            return True
        return False

    def walk(self, crate, mod_file, prefix):
        # Children are prefix-relative: a new (crate, prefix) mapping
        # re-walks them (shared files, e.g. tests/support/).
        if not self.add_mapping(mod_file, crate, prefix):
            return
        if mod_file not in self.texts:
            return
        blanked = self.blanked(mod_file)
        original = self.texts[mod_file]
        spans = inline_mod_spans(blanked)
        for match in MOD_DECL_RE.finditer(blanked):
            child, kind = match.groups()
            if kind != ";":
                continue
            predicates = preceding_cfgs(blanked, original, match.start())
            if not self.edge_on(
                predicates, package_of(mod_file, self.prefixes)
            ):
                continue
            scope = [
                name
                for name, _, _ in module_path_at(blanked, match.start(), spans)
            ]
            path_attr = preceding_path_attr(original, blanked, match.start())
            if path_attr:
                target = os.path.normpath(
                    os.path.join(os.path.dirname(mod_file), path_attr)
                )
                if target in self.present:
                    self.walk(crate, target, prefix + scope + [child])
                continue
            target = self.sibling(mod_file, scope, child)
            if target:
                self.walk(crate, target, prefix + scope + [child])
        for match in re.finditer(r"include!\s*\(", blanked):
            depth, pos = 1, match.end()
            while pos < len(blanked) and depth:
                if blanked[pos] == "(":
                    depth += 1
                elif blanked[pos] == ")":
                    depth -= 1
                pos += 1
            if depth:
                continue
            arg = original[match.end() : pos - 1].strip()
            literal = re.match(r'"([^"]+)"$', arg)
            if literal is None:
                # Generated (concat!/env!) or dynamic: not a
                # tracked file edge. Errors there refuse loudly.
                continue
            target = os.path.normpath(
                os.path.join(os.path.dirname(mod_file), literal.group(1))
            )
            if target not in self.present:
                continue
            scope = [
                name
                for name, _, _ in module_path_at(blanked, match.start(), spans)
            ]
            self.includes.setdefault(target, []).append(
                (mod_file, prefix + scope)
            )
            self.walk(crate, target, prefix + scope)

    def inline_spans(self, path):
        if not hasattr(self, "_spans_cache"):
            self._spans_cache = {}
        if path not in self._spans_cache:
            self._spans_cache[path] = inline_mod_spans(self.blanked(path))
        return self._spans_cache[path]

    def modules_of(self, path, pos=None):
        """[(crate, segments)] for a file, extending into inline mods."""
        if path not in self.modmap:
            return []
        if pos is None:
            return [(crate, list(prefix)) for crate, prefix in self.modmap[path]]
        blanked = self.blanked(path)
        scope = [
            name
            for name, _, _ in module_path_at(
                blanked, pos, self.inline_spans(path)
            )
        ]
        return [
            (crate, list(prefix) + scope)
            for crate, prefix in self.modmap[path]
        ]

    def import_bindings(self, path):
        """{name: [segments]} bound by the file's uses (cached)."""
        if not hasattr(self, "_bindings_cache"):
            self._bindings_cache = {}
        if path not in self._bindings_cache:
            bindings = {}
            for name, segments in parse_use_entries(self.blanked(path)):
                if not segments or segments[-1] == "*":
                    continue
                bindings.setdefault(name, []).append(segments)
            self._bindings_cache[path] = bindings
        return self._bindings_cache[path]

    def resolve_module(self, crate, segments):
        """File holding a module path, or None (first mapping wins)."""
        return self.index.get((crate, tuple(segments)))


# ---------------------------------------------------------------------------
# Use-path resolution + import rewriting
# ---------------------------------------------------------------------------

DECL_KEYWORDS = ("fn", "enum", "struct", "const", "static", "type", "trait")


def find_item_decl(blanked_lines, ident):
    """Line of the unique `keyword ident` declaration, or None."""
    pattern = re.compile(
        r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?("
        + "|".join(DECL_KEYWORDS)
        + r")\s+"
        + re.escape(ident)
        + r"\b"
    )
    hits = [
        number
        for number, line in enumerate(blanked_lines, 1)
        if pattern.match(line)
    ]
    if len(hits) != 1:
        return None
    return hits[0]


def find_module_imports(graph, module_file, ident):
    """[(segments, is_pub, pos)] binding `ident` in a module file."""
    blanked = graph.blanked(module_file)
    found = []
    for match in USE_RE.finditer(blanked):
        is_pub = match.group(0).lstrip().startswith("pub")
        _, items = split_use_group(match.group(1))
        for segments, alias in items:
            name = alias or (segments[-1] if segments else "")
            if name == ident and segments and segments[-1] != "*":
                found.append((segments, is_pub, match.start()))
    return found


def resolve_use_path(graph, lib_crate, dep_edges, path, pos, segments, markers, seen=None):
    """Marker key (file, item) a use-path names, or None.

    Exact path resolution against the module graph with marker
    cross-checks; anything unresolvable returns None (never a
    guess). Shared files resolve under every mapping: agreement
    or a typed refusal.
    """
    if not segments or "*" in segments:
        return None
    if seen is None:
        seen = set()
    # Backstop only: every recursion consumes an existing path, so
    # legitimate chains are a handful deep (seen-guard ends cycles).
    if len(seen) > 12:
        return None
    key = (path, tuple(segments))
    if key in seen:
        return None
    seen = seen | {key}
    mappings = graph.modules_of(path, pos)
    if not mappings:
        return None
    if not hasattr(graph, "_resolve_cache"):
        graph._resolve_cache = {}
    results = set()
    for crate, scope in mappings:
        cache_key = (path, crate, tuple(scope), tuple(segments), frozenset(seen))
        if cache_key in graph._resolve_cache:
            hit = graph._resolve_cache[cache_key]
        else:
            hit = resolve_under(
                graph, lib_crate, dep_edges, path, pos, crate, scope,
                segments, markers, seen,
            )
            graph._resolve_cache[cache_key] = hit
        if hit is not None:
            results.add(hit)
    if not results:
        return None
    if len(results) > 1:
        raise Refusal(
            "probe-shared-file-ambiguity",
            f"{path} {'::'.join(segments)} -> {sorted(results)}",
        )
    return results.pop()


def resolve_under(graph, lib_crate, dep_edges, path, pos, crate, scope, segments, markers, seen):
    """Single-mapping resolution; None when foreign/unresolvable."""
    first = segments[0]
    if first == "crate":
        crate_root, rest = crate, segments[1:]
    elif first == "self":
        crate_root, rest = crate, scope + segments[1:]
    elif first == "super":
        depth = 0
        while depth < len(segments) and segments[depth] == "super":
            depth += 1
        if depth > len(scope):
            return None
        crate_root, rest = crate, scope[: len(scope) - depth] + segments[depth:]
    elif first == lib_crate and (
        crate == lib_crate or lib_crate in dep_edges.get(crate, set())
    ):
        crate_root, rest = lib_crate, segments[1:]
    elif len(segments) == 1:
        return resolve_bare_name(
            graph, lib_crate, dep_edges, path, pos, crate, scope, first, markers, seen
        )
    else:
        return resolve_bare_first(
            graph, lib_crate, dep_edges, path, pos, crate, scope, segments, markers, seen
        )
    if not rest:
        return None
    module_file = graph.resolve_module(crate_root, rest[:-1])
    if module_file is None:
        return None
    return resolve_in_module(
        graph, lib_crate, dep_edges, module_file, rest[-1], markers, seen,
        crate, scope,
    )


def resolve_bare_name(graph, lib_crate, dep_edges, path, pos, crate, scope, name, markers, seen):
    """Marker key for single-segment `use Name`, or None."""
    module_file = graph.resolve_module(crate, scope)
    if module_file is not None:
        decl_line = find_item_decl(
            graph.blanked(module_file).splitlines(), name
        )
        if decl_line is not None:
            key = (module_file, name)
            if key in markers and markers[key] == decl_line:
                return key
            return None
    for bound in graph.import_bindings(path).get(name, []):
        hit = resolve_use_path(
            graph, lib_crate, dep_edges, path, pos, bound, markers, seen
        )
        if hit is not None:
            return hit
    return None


def module_file_for(graph, crate, segments):
    """File holding a module path with a possible inline tail."""
    for cut in range(len(segments), -1, -1):
        if graph.resolve_module(crate, segments[:cut]) is None:
            continue
        tail = segments[cut:]
        if not tail:
            return graph.resolve_module(crate, segments[:cut])
        found = descend_inline(graph, crate, segments[:cut], tail)
        if found is not None:
            return found
        return None
    return None


def resolve_module_file(graph, lib_crate, dep_edges, crate, scope, segments):
    """(file, crate, segments) for an absolute-ized module path."""
    if not segments:
        file = graph.resolve_module(crate, scope)
        return (file, crate, list(scope)) if file else None
    first = segments[0]
    if first == "crate":
        base_crate, base = crate, list(segments[1:])
    elif first == "self":
        base_crate, base = crate, list(scope) + list(segments[1:])
    elif first == "super":
        depth = 0
        while depth < len(segments) and segments[depth] == "super":
            depth += 1
        if depth > len(scope):
            return None
        base_crate = crate
        base = list(scope)[: len(scope) - depth] + list(segments[depth:])
    elif first == lib_crate and (
        crate == lib_crate or lib_crate in dep_edges.get(crate, set())
    ):
        base_crate, base = lib_crate, list(segments[1:])
    else:
        base_crate, base = crate, list(scope) + list(segments)
    file = module_file_for(graph, base_crate, base)
    if file is None:
        return None
    return file, base_crate, base


def resolve_bare_first(graph, lib_crate, dep_edges, path, pos, crate, scope, segments, markers, seen):
    """Marker key for `use Name::rest`, or None.

    The first segment resolves in scope: a child module, a
    same-module declared item (variants through enums), or one of
    the file's own imports (all bindings must agree). Anything
    else is an extern crate (foreign). Import bindings resolve
    SEMANTICALLY (bound module or item first), never by textual
    substitution (which grows segments without bound on alias
    cycles).
    """
    first, rest = segments[0], segments[1:]
    # (i) Child module (file-backed or inline): descend, then the item.
    target = module_file_for(graph, crate, scope + [first] + rest[:-1])
    if target is not None:
        hit = resolve_in_module(
            graph, lib_crate, dep_edges, target, rest[-1], markers, seen,
            crate, scope,
        )
        if hit is not None:
            return hit
    # (ii) Same-module declared item (variants through enums).
    scope_file = graph.resolve_module(crate, scope)
    if scope_file is not None:
        decl_line = find_item_decl(
            graph.blanked(scope_file).splitlines(), first
        )
        if decl_line is not None:
            key = (scope_file, first)
            if key in markers and markers[key] == decl_line and rest:
                return key
            return None
    # (iii) The file's own imports: resolve the bound path first.
    # A bound module continues with `rest`; a bound item names
    # itself (`Name::rest` can only be enum::variant then, which
    # the clean-tree precheck guarantees).
    bindings = graph.import_bindings(path).get(first, [])
    results = set()
    for bound in bindings:
        located = resolve_module_file(
            graph, lib_crate, dep_edges, crate, scope, list(bound)
        )
        if located is not None:
            _, mod_crate, mod_segs = located
            deeper = module_file_for(graph, mod_crate, mod_segs + rest[:-1])
            if deeper is not None:
                hit = resolve_in_module(
                    graph, lib_crate, dep_edges, deeper, rest[-1],
                    markers, seen, crate, scope,
                )
                if hit is not None:
                    results.add(hit)
            continue
        hit = resolve_use_path(
            graph, lib_crate, dep_edges, path, pos, bound, markers, seen
        )
        if hit is not None:
            results.add(hit)
    if len(results) > 1:
        raise Refusal(
            "probe-cfg-import-ambiguity",
            f"{path} {'::'.join(segments)}",
        )
    if results:
        return results.pop()
    return None


def descend_inline(graph, crate, prefix, segments):
    """Module file after verifying inline child segments, or None."""
    module_file = graph.resolve_module(crate, prefix)
    if module_file is None:
        return None
    if not segments:
        return module_file
    blanked = graph.blanked(module_file)
    inline = {
        match.group(1)
        for match in MOD_DECL_RE.finditer(blanked)
        if match.group(2) == "{"
    }
    for segment in segments:
        if segment not in inline:
            return None
    return module_file


# ---------------------------------------------------------------------------
# Pattern-position const uses (binding fallback is silent to renames)
# ---------------------------------------------------------------------------

def _in_macro_lines(number, macro_spans):
    return any(first <= number <= last for _, first, last in macro_spans)


def macro_call_spans(blanked):
    """[(start_off, end_off)] for `name!(...)`/`[...]`/`{...}` calls."""
    spans = []
    pairs = {"(": ")", "[": "]", "{": "}"}
    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)!\s*([(\[{])", blanked):
        opener = match.group(2)
        closer = pairs[opener]
        depth, i = 1, match.end()
        while i < len(blanked) and depth:
            if blanked[i] == opener:
                depth += 1
            elif blanked[i] == closer:
                depth -= 1
            i += 1
        if not depth:
            spans.append((match.start(), i))
    return spans


def _in_spans(pos, spans):
    return any(start < pos < end for start, end in spans)


def match_arm_lhs_spans(blanked, starts, macro_spans, call_spans):
    """[(start_off, end_off)] of match-arm left-hand sides.

    `=>` outside macro definitions and macro calls is a match arm
    and nothing else (closures use `->`). The LHS runs back to
    the nearest arm separator at depth zero. Template and
    macro-opaque code is skipped (R-rowed, never U).
    """
    spans = []
    for match in re.finditer(r"=>", blanked):
        pos = match.start()
        line = line_of(starts, pos)
        if _in_macro_lines(line, macro_spans):
            continue
        if _in_spans(pos, call_spans):
            continue
        depth, i = 0, pos - 1
        while i >= 0:
            char = blanked[i]
            if char in ")]}":
                depth += 1
            elif char in "([{":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and char in ",;":
                break
            i -= 1
        spans.append((i + 1, pos))
    return spans


def let_pattern_spans(blanked, starts, macro_spans, call_spans):
    """[(start_off, end_off)] of if/while-let refutable patterns.

    Bare `if let X` is always a binding, but nested positions
    (`if let Some(C)`) can name consts, including let-chains
    (`if a && let Some(C) = b`). Plain `let`/`for`/params are
    irrefutable (bindings only) and skipped.
    """
    spans = []
    for keyword in ("if", "while"):
        for match in re.finditer(r"\b" + keyword + r"\b", blanked):
            # Condition runs to the body `{` at depth zero.
            depth, i = 0, match.end()
            cond_end = None
            while i < len(blanked):
                char = blanked[i]
                if char in "([":
                    depth += 1
                elif char in ")]":
                    depth -= 1
                elif depth == 0 and char == "{":
                    cond_end = i
                    break
                elif depth == 0 and char == ";":
                    break
                i += 1
            if cond_end is None:
                continue
            condition = blanked[match.end() : cond_end]
            for let in re.finditer(r"\blet\b", condition):
                pos = match.end() + let.end()
                if _in_spans(pos, call_spans):
                    continue
                # Pattern runs to the top-level `=` (not `==`, `=>`).
                depth, i = 0, pos
                while i < len(blanked):
                    char = blanked[i]
                    if char in "([":
                        depth += 1
                    elif char in ")]":
                        depth -= 1
                    elif depth == 0 and char == "=":
                        nxt = blanked[i + 1] if i + 1 < len(blanked) else ""
                        prv = blanked[i - 1] if i > 0 else ""
                        if nxt not in ("=", ">") and prv not in (
                            "=", "!", "<", ">",
                        ):
                            break
                    elif depth == 0 and (char == "{" or char == "&"):
                        break
                    i += 1
                line = line_of(starts, pos)
                if _in_macro_lines(line, macro_spans):
                    continue
                spans.append((pos, i))
    return spans


def matches_macro_spans(blanked, starts, macro_spans):
    """[(start_off, end_off)] of `matches!`/`assert_matches!` patterns."""
    spans = []
    for match in re.finditer(
        r"\b(?:matches|assert_matches|debug_assert_matches)!\s*\(", blanked
    ):
        depth, pos, first_comma = 1, match.end(), None
        i = match.end()
        while i < len(blanked) and depth:
            char = blanked[i]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    break
            elif char == "," and depth == 1 and first_comma is None:
                first_comma = i
            i += 1
        if depth or first_comma is None:
            continue
        line = line_of(starts, first_comma)
        if _in_macro_lines(line, macro_spans):
            continue
        spans.append((first_comma + 1, i))
    return spans


def _has_top_or(fragment):
    """True when `|` appears at paren/bracket depth zero."""
    depths = _fragment_depths(fragment)
    for match in re.finditer(r"\|", fragment):
        if depths[match.start()] == 0:
            # Exclude `||` (closures/or-expressions, not patterns).
            after = fragment[match.end() : match.end() + 1]
            before = fragment[max(0, match.start() - 1) : match.start()]
            if after != "|" and before != "|":
                return True
    return False


def _fragment_depths(fragment):
    """Paren/bracket depth at each offset.

    Braces stay out of the depth: struct patterns keep their
    fields at depth zero so `{ field: CONST }` still resolves,
    while `{ x }` shorthand is excluded by its own rule.
    """
    depths, depth = [0] * (len(fragment) + 1), 0
    for i, char in enumerate(fragment):
        if char in "([":
            depth += 1
        elif char in ")]":
            depth = max(0, depth - 1)
        depths[i + 1] = depth
    return depths


def lhs_bare_idents(fragment, top_or=False):
    """Bare ident offsets in a pattern fragment, minus binding forms.

    Skips `_`, `x @ ...`, `ref`/`mut` bindings, struct-shorthand
    fields (`{ x }`), and qualified/called/braced paths. In
    if/while-let spans without a top-level `|` (top_or False), a
    top-level bare ident always binds and is skipped; or-branches
    and nested positions can name consts.
    """
    depths = _fragment_depths(fragment)
    hits = []
    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", fragment):
        word = match.group(1)
        if word == "_":
            continue
        if depths[match.start()] == 0 and not top_or:
            # Bare top-level without alternatives binds. (Match
            # arms and matches! always pass top_or=True: bare
            # idents there resolve const-first.)
            continue
        after = fragment[match.end() : match.end() + 3].lstrip()
        if after.startswith("::") or after.startswith("(") or after.startswith("{"):
            continue
        if after.startswith(":"):
            # Struct-pattern field name (`S { field: ... }`).
            continue
        before = fragment[max(0, match.start() - 12) : match.start()]
        if re.search(r"\b(ref|mut)\s+$", before):
            continue
        if re.search(r"@\s*$", before):
            continue
        # `{ x }` shorthand binds; `{ x: ... }` does not.
        open_brace = fragment.rfind("{", 0, match.start())
        if open_brace >= 0:
            between = fragment[open_brace + 1 : match.start()]
            if re.match(r"\s*$", between):
                rest = fragment[match.end() :]
                if not rest.lstrip().startswith(":"):
                    continue
        hits.append((match.start(), word))
    return hits


def const_visible_at(graph, lib_crate, dep_edges, path, pos, ident, markers):
    """'marker', 'twin', or None for a const ident at a position.

    Precedence follows the language: same-module declarations
    shadow everything; explicit imports shadow globs (each
    resolved exactly); globs resolve through their target
    module's declarations. File-level over-approximation across
    cfg-alternatives (any-marker wins): sound for recall, with
    each row reviewed for precision. Shared-file disagreement
    refuses.
    """
    mappings = graph.modules_of(path, pos)
    verdicts = set()
    for crate, scope in mappings:
        module_file = graph.resolve_module(crate, scope)
        if module_file is None:
            continue
        decl_line = find_item_decl(
            graph.blanked(module_file).splitlines(), ident
        )
        if decl_line is None:
            continue
        key = (module_file, ident)
        if key in markers and markers[key] == decl_line:
            verdicts.add("marker")
        else:
            verdicts.add("twin")
    if len(verdicts) > 1:
        raise Refusal(
            "probe-shared-file-ambiguity", f"{path} decl {ident}"
        )
    if verdicts:
        return verdicts.pop()
    entries = parse_use_entries(graph.blanked(path))
    explicit_twin = False
    for name, segments in entries:
        if not segments or segments[-1] == "*":
            continue
        if name != ident:
            continue
        hit = resolve_use_path(
            graph, lib_crate, dep_edges, path, pos, segments, markers,
        )
        if hit is not None and hit[1] == ident:
            return "marker"
        explicit_twin = True
    for _name, segments in entries:
        if not segments or segments[-1] != "*":
            continue
        base = segments[:-1]
        for crate, scope in mappings:
            located = resolve_module_file(
                graph, lib_crate, dep_edges, crate, scope, base
            )
            if located is None:
                continue
            target, _, _ = located
            decl_line = find_item_decl(
                graph.blanked(target).splitlines(), ident
            )
            if decl_line is None:
                continue
            if (target, ident) in markers and markers[(target, ident)] == decl_line:
                return "marker"
            explicit_twin = True
    if explicit_twin:
        return "twin"
    return None


def mirrored_const_idents(mirrors, markers, root):
    """{ident} for mirrored items declared as `const`."""
    consts = set()
    cache = {}
    for old_file, item in mirrors:
        if "::" in item or not item[:1].isupper():
            continue
        line = markers.get((old_file, item))
        if line is None:
            continue
        if old_file not in cache:
            with open(os.path.join(root, old_file)) as handle:
                cache[old_file] = handle.read().splitlines()
        decl = cache[old_file][line - 1]
        if re.match(
            r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?const\s+"
            + re.escape(item)
            + r"\b",
            decl,
        ):
            consts.add(item)
    return consts


def scan_pattern_consts(root, files, graph, lib_crate, dep_edges, mirrors, markers,
                        consts, skip_lines=()):
    """U rows for visible mirrored consts in pattern positions.

    Renaming a const turns its pattern uses into bindings silently
    (no error), so these are found structurally: bare const idents
    inside match-arm, if/while-let, and matches!-pattern spans,
    with marker visibility at that point. Lines in skip_lines
    (already R-rowed) are left alone.
    """
    skip = set(skip_lines)
    rows = []
    for path in files:
        if not graph.modules_of(path):
            continue
        full = os.path.join(root, path)
        with open(full) as handle:
            text = handle.read()
        blanked = graph.blanked(path)
        starts = line_starts(blanked)
        macro_spans = macro_def_spans(blanked)
        call_spans = macro_call_spans(blanked)
        spans = [
            (start, end, True)
            for start, end in match_arm_lhs_spans(
                blanked, starts, macro_spans, call_spans
            )
        ]
        for start, end in let_pattern_spans(
            blanked, starts, macro_spans, call_spans
        ):
            fragment = blanked[start:end]
            top_or = _has_top_or(fragment)
            spans.append((start, end, top_or))
        spans += [
            (start, end, True)
            for start, end in matches_macro_spans(blanked, starts, macro_spans)
        ]
        if not spans:
            continue
        for start, end, top_or in spans:
            fragment = blanked[start:end]
            for rel, word in lhs_bare_idents(fragment, top_or):
                if word not in consts:
                    continue
                pos = start + rel
                number = line_of(starts, pos)
                if (path, number) in skip:
                    continue
                verdict = const_visible_at(
                    graph, lib_crate, dep_edges, path, pos, word, markers
                )
                if verdict == "marker":
                    item = next(
                        item for _, item in mirrors if item == word
                    )
                    rows.append((path, number, "U", item))
    return rows


# ---------------------------------------------------------------------------
# Separate crates (cargo never compiles dependents of the broken lib)
# ---------------------------------------------------------------------------

PATH_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\b"
)


def scope_returners(root, files, scopes):
    """{fn_name} for lib fns returning a method-scope type.

    Signatures scanned textually (return position mention of the
    scope or one of its type aliases). Over-approximate on purpose:
    a missed returner could hide a cross-crate method call.
    """
    texts = {}
    for path in files:
        if not path.startswith("src/"):
            continue
        try:
            with open(os.path.join(root, path)) as handle:
                texts[path] = blank_noncode(handle.read())[0]
        except OSError:
            continue
    aliases = {}
    for blanked in texts.values():
        for match in re.finditer(
            r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^;{}]*>)?\s*=\s*([^;]+);",
            blanked,
        ):
            name, target = match.group(1), match.group(2)
            for scope in scopes:
                if re.search(r"\b" + re.escape(scope) + r"\b", target):
                    aliases[name] = scope
    names = set()
    changed = True
    while changed:
        changed = False
        for blanked in texts.values():
            for match in re.finditer(
                r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^;{}]*>)?\s*"
                r"\([^;{}]*\)\s*(?:->\s*([^{\n;]+))?",
                blanked,
            ):
                ret = match.group(2) or ""
                if any(
                    re.search(r"\b" + re.escape(s) + r"\b", ret)
                    for s in list(scopes) + list(aliases) + list(names)
                ):
                    if match.group(1) not in names:
                        names.add(match.group(1))
                        changed = True
    return names


def attribute_separate_crates(root, files, graph, lib_crate, dep_edges, mirrors,
                              markers, prefixes, skip_lines=()):
    """(U rows, R rows) for the lib's own separate-crate targets.

    Cargo skips dependents of the failed lib, so bins, tests,
    examples and benches never error in probe runs. Their callers
    resolve exactly instead: imports and `::` paths through the
    module graph (U), visible consts in macro args (U), method
    calls naming the scope or a scope-returner (R, reviewed),
    macro-opaque and otherwise unresolvable bare mentions (R).
    Member crates compiled independently need nothing (a mention
    without an error there is foreign). Returns (u_rows, r_rows).
    """
    lib_package = package_of("src/lib.rs", prefixes)
    bare_of = {item: item for _, item in mirrors if "::" not in item}
    method_of = {}
    scope_of = {}
    for _, item in mirrors:
        if "::" in item:
            scope, name = item.rsplit("::", 1)
            method_of[name] = item
            scope_of[name] = scope
    scopes = set(scope_of.values())
    returners = scope_returners(root, files, scopes)
    targets = []
    for path in files:
        mappings = graph.modules_of(path)
        if not mappings:
            continue
        if any(crate == lib_crate for crate, _ in mappings):
            continue
        if package_of(path, prefixes) != lib_package:
            continue
        targets.append(path)
    skip = set(skip_lines)
    u_rows, r_rows = [], []
    for path in targets:
        full = os.path.join(root, path)
        with open(full) as handle:
            text = handle.read()
        blanked = graph.blanked(path)
        starts = line_starts(blanked)
        call_spans = macro_call_spans(blanked)
        # Imports resolving to markers.
        for match in USE_RE.finditer(blanked):
            _, items = split_use_group(match.group(1))
            for segments, _alias in items:
                if not segments or segments[-1] == "*":
                    continue
                key = resolve_use_path(
                    graph, lib_crate, dep_edges, path, match.start(),
                    segments, markers,
                )
                if key is None:
                    continue
                _, item = key
                if "::" in item:
                    raise Refusal("probe-method-import", f"{path} {item}")
                number = line_of(starts, match.start())
                if (path, number) not in skip:
                    u_rows.append((path, number, "U", item))
        use_spans = [
            (umatch.start(), umatch.end())
            for umatch in USE_RE.finditer(blanked)
        ]
        # `::` paths: longest module prefix, then head-marker rule
        # (enum::variant names the enum; Scope::method names both).
        # Paths inside use statements belong to their import rows.
        for match in PATH_RE.finditer(blanked):
            if _in_spans(match.start(), use_spans):
                continue
            segments = match.group(1).split("::")
            number = line_of(starts, match.start())
            if (path, number) in skip:
                continue
            key = resolve_use_path(
                graph, lib_crate, dep_edges, path, match.start(),
                segments, markers,
            )
            if key is not None:
                u_rows.append((path, number, "U", key[1]))
                continue
            head, rest = segments[0], segments[1:]
            if len(segments) < 2 or not rest:
                continue
            head_hit = resolve_use_path(
                graph, lib_crate, dep_edges, path, match.start(),
                [head], markers,
            )
            if head_hit is None:
                continue
            u_rows.append((path, number, "U", head_hit[1]))
            if len(rest) == 1 and rest[0] in method_of:
                if head_hit[1] == scope_of[rest[0]]:
                    u_rows.append((path, number, "U", method_of[rest[0]]))
        # Bare mentions of bare items (single alternation pass).
        mention_re = re.compile(
            r"\b(" + "|".join(sorted(bare_of, key=len, reverse=True)) + r")\b"
        )
        for match in mention_re.finditer(blanked):
            ident = match.group(1)
            pos = match.start()
            number = line_of(starts, pos)
            if (path, number) in skip:
                continue
            before = blanked[max(0, pos - 2) : pos]
            after = blanked[pos + len(ident) : pos + len(ident) + 2]
            if before.endswith("::") or after.startswith("::"):
                continue
            if _in_spans(pos, use_spans):
                continue
            if _in_spans(pos, call_spans):
                verdict = const_visible_at(
                    graph, lib_crate, dep_edges, path, pos, ident, markers
                )
                if verdict == "marker":
                    u_rows.append((path, number, "U", ident))
                else:
                    r_rows.append(
                        (path, number, "R", ident, "macro-arg-mention")
                    )
                continue
            verdict = const_visible_at(
                graph, lib_crate, dep_edges, path, pos, ident, markers
            )
            if verdict == "marker":
                u_rows.append((path, number, "U", ident))
            elif verdict is None:
                r_rows.append(
                    (path, number, "R", ident, "cross-crate-bare-unresolved")
                )
        # Method calls: R only with scope or returner evidence.
        for name, item in method_of.items():
            scope = scope_of[name]
            scope_named = re.search(r"\b" + re.escape(scope) + r"\b", blanked)
            returner_called = any(
                re.search(r"\b" + re.escape(ret) + r"\s*(::|\()", blanked)
                for ret in returners
            )
            if not scope_named and not returner_called:
                continue
            for match in re.finditer(r"\." + re.escape(name) + r"\b", blanked):
                number = line_of(starts, match.start())
                if (path, number) in skip:
                    continue
                r_rows.append(
                    (path, number, "R", item, "cross-crate-method-unproven")
                )
    return u_rows, r_rows


def resolve_in_module(graph, lib_crate, dep_edges, module_file, ident, markers, seen,
                      use_crate, use_scope):
    """Marker key for `ident` in a module file, following imports.

    `pub use` hops always; private-import hops only when the
    hop's module is an ancestor-or-self of the use site (exact
    child-visibility: descendants see ancestor privates through
    any path spelling, others get E0603). Followed paths resolve
    relative to their DEFINING module. Shared files: agreement
    across mappings or a typed refusal.
    """
    if (module_file, ident) in seen:
        return None
    seen.add((module_file, ident))
    decl_line = find_item_decl(graph.blanked(module_file).splitlines(), ident)
    if decl_line is not None:
        key = (module_file, ident)
        if key in markers and markers[key] == decl_line:
            return key
        return None
    bindings = find_module_imports(graph, module_file, ident)
    if not bindings:
        return None
    mappings = graph.modules_of(module_file)
    if not mappings:
        return None
    blanked = graph.blanked(module_file)
    spans = graph.inline_spans(module_file)
    results = set()
    for target, is_pub, use_pos in bindings:
        for mod_crate, mod_scope in mappings:
            # The import's defining scope (file mapping extended
            # with its inline scope) governs both visibility and
            # the followed path's relative segments.
            defining = list(mod_scope) + [
                name
                for name, _, _ in module_path_at(blanked, use_pos, spans)
            ]
            if not is_pub and not (
                mod_crate == use_crate
                and use_scope[: len(defining)] == defining
            ):
                continue
            hit = resolve_under(
                graph, lib_crate, dep_edges, module_file, use_pos,
                mod_crate, defining, target, markers, seen,
            )
            if hit is not None:
                results.add(hit)
    if len(results) > 1:
        raise Refusal(
            "probe-shared-file-ambiguity",
            f"{module_file} import {ident}",
        )
    return results.pop() if results else None


def rewrite_resolving_imports(probe, files, graph, lib_crate, dep_edges, markers, probe_of,
                              skip_lines=()):
    """Rewrite imports resolving to mirrored items to probe names.

    Returns [(file, line, item)] recorded for U rows. Only exact
    marker matches are rewritten; globs, foreign paths and twins
    are left untouched. Lines in skip_lines (R-flagged regions)
    keep their text. Splices run back to front so offsets stay
    valid without rescanning.
    """
    skip = set(skip_lines)
    recorded = []
    for path in files:
        if not graph.modules_of(path):
            continue
        full = os.path.join(probe, path)
        with open(full) as handle:
            lines = handle.read().splitlines(keepends=True)
        text = "".join(lines)
        blanked = blank_noncode(text)[0]
        starts = line_starts(blanked)
        splices = []
        for match in USE_RE.finditer(blanked):
            end = match.end()
            statement = match.group(0)
            # Prefilter: resolution only for statements mentioning
            # a mirrored ident (substring; word-match implies it).
            if not any(ident in statement for ident in probe_of):
                continue
            _, items = split_use_group(match.group(1))
            for segments, _alias in items:
                if not segments or segments[-1] == "*":
                    continue
                key = resolve_use_path(
                    graph, lib_crate, dep_edges, path, match.start(),
                    segments, markers,
                )
                if key is None:
                    continue
                _decl_file, item = key
                if "::" in item:
                    raise Refusal("probe-method-import", f"{path} {item}")
                target = segments[-1]
                stmt_text = text[match.start():end]
                occurrences = [
                    m.start()
                    for m in re.finditer(
                        r"\b" + re.escape(target) + r"\b", stmt_text
                    )
                ]
                if len(occurrences) != 1:
                    raise Refusal(
                        "probe-import-rewrite-ambiguous",
                        f"{path} {'::'.join(segments)}",
                    )
                splices.append(
                    (match.start() + occurrences[0], target, probe_of[item], item)
                )
        splices = [
            splice
            for splice in splices
            if (path, line_of(starts, splice[0])) not in skip
        ]
        for absolute, target, new, item in sorted(splices, reverse=True):
            line_no = line_of(starts, absolute)
            line_off = sum(len(line) for line in lines[: line_no - 1])
            column = absolute - line_off
            line_text = lines[line_no - 1]
            if line_text[column : column + len(target)] != target:
                raise Refusal("probe-import-splice", f"{path}:{line_no}")
            lines[line_no - 1] = (
                line_text[:column] + new + line_text[column + len(target) :]
            )
            recorded.append((path, line_no, item))
        if splices:
            atomic_write_lines(full, lines)
    return recorded


# ---------------------------------------------------------------------------
# Check runner
# ---------------------------------------------------------------------------

def check_configs():
    """[(name, cargo_flags, {package: features})] for valid configs.

    `--all-features` is invalid on this tree (small-ring breaks a
    ring-size assert), so coverage follows CI's valid workspace
    configs plus per-package combos for the remaining
    mention-gating features (cross-package `--features` with
    `--workspace` is left to cargo's judgment nowhere).
    """
    return [
        ("default", ["--workspace", "--all-targets"],
         {"p11scope": {"wide-detailed-2112"}}),
        (
            "stub",
            [
                "--workspace", "--all-targets",
                "--no-default-features", "--features",
                "stub-object-attributes",
            ],
            {"p11scope": {"stub-object-attributes"}},
        ),
        (
            "combo-root",
            [
                "-p", "p11scope", "--all-targets", "--features",
                ",".join(
                    [
                        "h6-reexec-diagnostic",
                        "skip-attribution",
                        "unsafe-unvalidated-metadata",
                    ]
                ),
            ],
            {
                "p11scope": {
                    "wide-detailed-2112",
                    "h6-reexec-diagnostic",
                    "skip-attribution",
                    "unsafe-unvalidated-metadata",
                }
            },
        ),
        (
            "combo-manifest",
            ["-p", "p11scope-manifest", "--all-targets", "--features", "identify"],
            {"p11scope-manifest": {"identify"}},
        ),
    ]


def run_check(probe, flags, cargo, timeout_s=None):
    """Run one probe check; yield (code, message, rendered, spans).

    Spans are [(file, start_line, end_line)] for primary spans.
    Waits as long as the build queue needs (no timeout by
    default). Refuses on infrastructure failure.
    """
    cmd = cargo + ["check", "--locked", "--message-format=json"]
    cmd.extend(flags)
    env = dict(os.environ)
    env["RUSTFLAGS"] = (env.get("RUSTFLAGS", "") + " --cap-lints=warn").strip()
    # One shared target dir per inventory: sequential checks reuse
    # dependency fingerprints (features/source differ per check, so
    # cargo still rebuilds exactly what changed).
    env["CARGO_TARGET_DIR"] = os.path.join(
        os.path.dirname(os.path.realpath(probe)), "target"
    )
    try:
        proc = subprocess.run(
            cmd,
            cwd=probe,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s,
            check=False,
            text=True,
        )
    except subprocess.TimeoutExpired:
        raise Refusal("probe-check-timeout", " ".join(cmd[-3:]))
    if proc.returncode not in (0, 101):
        raise Refusal(
            "probe-check-infra", f"exit {proc.returncode} (expected 0 or 101)"
        )
    errors = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            envelope = json.loads(line)
        except ValueError:
            continue
        if envelope.get("reason") != "compiler-message":
            continue
        message = envelope.get("message", {})
        if message.get("level") != "error":
            continue
        code = (message.get("code") or {}).get("code")
        text = message.get("message") or ""
        rendered = message.get("rendered") or ""
        spans = []
        for span in message.get("spans", []) or []:
            if not span.get("is_primary"):
                continue
            name = span.get("file_name", "")
            if not name.endswith(".rs"):
                continue
            spans.append(
                (name, span.get("line_start", 0), span.get("line_end", 0))
            )
        errors.append((code, text, rendered, spans))
    return errors


def collect_run(probe, cargo, configs):
    """[(config, code, message, rendered, spans)] over configs."""
    errors = []
    for name, flags, _features in configs:
        for code, message, rendered, spans in run_check(probe, flags, cargo):
            errors.append((name, code, message, rendered, spans))
    return errors


# ---------------------------------------------------------------------------
# Error attribution
# ---------------------------------------------------------------------------

# Resolution failures: the mentioned ident failed to resolve, so it
# names the renamed item (a shadowed local would have resolved).
# E0422: struct/variant/union constructors. E0408: unresolved
# consts in or-patterns (rustc reports a binding failure).
BARE_U_CODES = {"E0408", "E0412", "E0422", "E0425", "E0433"}

E0599_PAIR_RE = re.compile(
    r"named `(" + IDENT + r")` found for [^`]*?`([^`]+)`"
)


def strip_type_wrappers(shown):
    """Receiver display -> nominal type name (`&mut Box<T>` -> `T`)."""
    text = shown.strip()
    while True:
        stripped = text
        stripped = re.sub(r"^&\s*(?:mut\s+)?", "", stripped)
        match = re.match(
            r"^(?:Box|Rc|Arc|RefCell|Cell|Mutex|RwLock|Pin)\s*<\s*(.*)\s*>$",
            stripped,
        )
        if match:
            stripped = match.group(1)
        stripped = re.sub(r"\s*<.*>$", "", stripped)
        stripped = stripped.strip()
        if stripped == text:
            return stripped.split("::")[-1].strip()
        text = stripped


def e0599_pair(message):
    """(method, type) from an E0599 message, or None."""
    match = E0599_PAIR_RE.search(message)
    if not match:
        return None
    return match.group(1), strip_type_wrappers(match.group(2))


def span_text_lines(probe, file_name, start, end):
    """Source lines covered by a span (probe tree)."""
    if os.path.isabs(file_name):
        full = file_name
    else:
        full = os.path.join(probe, file_name)
    try:
        with open(full) as handle:
            lines = handle.read().splitlines()
    except OSError:
        return []
    return lines[start - 1 : end]


def attribute_errors(probe, errors, mirrors, markers, methods_only, tracked):
    """Partition errors into U rows, R rows, and ignored cascades.

    Returns (u_rows, r_rows). Refuses on rewritten-import
    breakage, probe-name leaks, unrewritten imports, E0599 shape
    drift, scope mismatch, and foreign/generated spans.
    """
    bare_of = {}
    for _old_file, item in mirrors:
        if "::" not in item:
            bare_of[item] = item
    method_of = {}
    for _old_file, item in mirrors:
        if "::" in item:
            _scope, name = item.rsplit("::", 1)
            method_of[name] = item
    scope_of = {}
    for _old_file, item in mirrors:
        if "::" in item:
            scope, name = item.rsplit("::", 1)
            scope_of[name] = scope
    u_rows, r_rows = [], []
    for _config, code, message, rendered, spans in errors:
        # Suggestions ("did you mean `Old__probe..`?") on legit
        # broken mentions are expected (glob users, qualified
        # paths): only a probe name inside a FAILED IMPORT proves
        # a botched rewrite.
        if code == "E0599":
            pair = e0599_pair(message)
            mentioned = {name for name in method_of if re.search(r"\b" + name + r"\b", message)}
            if pair is None:
                if mentioned:
                    raise Refusal(
                        "probe-e0599-shape", f"{message[:120]}"
                    )
                continue
            method, receiver = pair
            if method not in method_of:
                continue
            if receiver != scope_of[method]:
                raise Refusal(
                    "probe-e0599-scope-mismatch",
                    f"{method} on {receiver} (want {scope_of[method]})",
                )
            item = method_of[method]
            for file_name, start, end in spans:
                rel = normalize_span(probe, file_name, tracked)
                covered = span_text_lines(probe, file_name, start, end)
                number = start
                for offset, line in enumerate(covered):
                    if re.search(r"\b" + re.escape(method) + r"\b", line):
                        number = start + offset
                        break
                u_rows.append((rel, number, "U", item))
            continue
        if code == "E0432":
            if "__probe" in message or "__probe" in rendered:
                where = (
                    f"{spans[0][0]}:{spans[0][1]}" if spans else "no-span"
                )
                raise Refusal(
                    "probe-rewrite-broke-import",
                    f"{where} {message[:100]}",
                )
            mentioned = {
                ident
                for ident in bare_of
                if re.search(r"\b" + re.escape(ident) + r"\b", message)
            }
            if mentioned:
                where = (
                    f"{spans[0][0]}:{spans[0][1]}" if spans else "no-span"
                )
                raise Refusal(
                    "probe-unrewritten-import",
                    f"{sorted(mentioned)} {where} {message[:100]}",
                )
            continue
        if code in BARE_U_CODES:
            if methods_only:
                for file_name, start, end in spans:
                    rel = normalize_span(probe, file_name, tracked)
                    covered = span_text_lines(probe, file_name, start, end)
                    for offset, line in enumerate(covered):
                        for ident in bare_of:
                            if re.search(r"\b" + re.escape(ident) + r"\b", line):
                                r_rows.append(
                                    (
                                        rel, start + offset, "R", ident,
                                        "method-run-bare-mention",
                                    )
                                )
                continue
            for file_name, start, end in spans:
                rel = normalize_span(probe, file_name, tracked)
                covered = span_text_lines(probe, file_name, start, end)
                for offset, line in enumerate(covered):
                    for ident in sorted(
                        {
                            found
                            for found in bare_of
                            if re.search(
                                r"\b" + re.escape(found) + r"\b", line
                            )
                        }
                    ):
                        u_rows.append((rel, start + offset, "U", ident))
            continue
        # Any other code at a line mentioning a mirrored ident is an
        # unhandled shape: refuse loudly per site (typed R row).
        for file_name, start, end in spans:
            covered = span_text_lines(probe, file_name, start, end)
            hits = set()
            for line in covered:
                for ident in list(bare_of) + list(method_of):
                    if re.search(r"\b" + re.escape(ident) + r"\b", line):
                        hits.add(ident)
            if hits:
                rel = normalize_span(probe, file_name, tracked)
                for offset, line in enumerate(covered):
                    for ident in sorted(hits):
                        if re.search(r"\b" + re.escape(ident) + r"\b", line):
                            item = bare_of.get(ident) or method_of.get(ident)
                            r_rows.append(
                                (
                                    rel, start + offset, "R", item,
                                    f"ambiguous-error:{code}",
                                )
                            )
    return u_rows, r_rows


def normalize_span(probe, file_name, tracked):
    """Repo-relative path for a span; refuses foreign/generated."""
    probe = os.path.realpath(probe)
    if os.path.isabs(file_name):
        try:
            rel = os.path.relpath(os.path.realpath(file_name), probe)
        except ValueError:
            raise Refusal("probe-foreign-span", file_name[:100])
        if rel.startswith(".."):
            raise Refusal("probe-foreign-span", file_name[:100])
    else:
        rel = os.path.normpath(file_name)
    if rel == "target" or rel.startswith("target" + os.sep):
        raise Refusal("probe-generated-span", rel[:100])
    if rel not in tracked:
        raise Refusal("probe-untracked-span", rel[:100])
    return rel


# ---------------------------------------------------------------------------
# Uncompiled files + invariants + inventory driver
# ---------------------------------------------------------------------------

def scan_uncompiled(root, files, graph, idents):
    """R rows for mirrored mentions in unreachable files.

    `why` distinguishes files outside every target root
    (separate workspace, spike/, strays) from cfg-pruned ones.
    """
    rows = []
    for path in files:
        if graph.modules_of(path):
            continue
        try:
            with open(os.path.join(root, path)) as handle:
                text = handle.read()
        except OSError:
            continue
        blanked_lines = blank_noncode(text)[0].splitlines()
        if path.startswith("crates/ebpf/"):
            why = "not-compiled:separate-workspace"
        elif path.startswith("spike/"):
            why = "not-compiled:spike"
        else:
            why = "not-compiled:unreachable"
        for number, line in enumerate(blanked_lines, 1):
            for ident in sorted(
                {
                    found
                    for found in idents
                    if re.search(r"\b" + re.escape(found) + r"\b", line)
                }
            ):
                rows.append((path, number, "R", ident, why))
    return rows


def check_invariants(mirrors, markers):
    """Refuse duplicate idents and marker-less mirrors."""
    seen = {}
    for old_file, item in mirrors:
        ident = item.rsplit("::", 1)[-1]
        if ident in seen:
            raise Refusal(
                "probe-ident-collision",
                f"{ident}: {seen[ident]} vs {(old_file, item)}",
            )
        seen[ident] = (old_file, item)
        if (old_file, item) not in markers:
            raise Refusal("marker-missing", f"{old_file} {item}")
    bare = [item for _, item in mirrors if "::" not in item]
    methods = [item for _, item in mirrors if "::" in item]
    return bare, methods


def rooted(root, path):
    return path if os.path.isabs(path) else os.path.join(root, path)


def cmd_inventory(args):
    root = os.path.realpath(args.root)
    mirrors = parse_mirrors(rooted(root, args.mirrors))
    markers = parse_markers(rooted(root, args.callers))
    bare, methods = check_invariants(mirrors, markers)
    idents = [item.rsplit("::", 1)[-1] for _, item in mirrors]
    cargo = cargo_prefix(args.p11_lock)
    metadata = cargo_metadata(root, cargo)
    roots = workspace_roots(metadata, root)
    dep_edges = target_dep_edges(metadata)
    prefixes = package_prefixes(metadata, root)
    configs = check_configs()
    lib_crate = None
    for package in metadata.get("packages", []):
        for target in package.get("targets", []):
            if "lib" in target.get("kind", []) and os.path.realpath(
                target["src_path"]
            ) == os.path.join(root, "src", "lib.rs"):
                lib_crate = target["name"]
    if lib_crate is None:
        raise Refusal("probe-no-lib", root)
    print(
        f"probe: {len(mirrors)} mirrors ({len(bare)} bare, "
        f"{len(methods)} methods), {len(roots)} roots, lib {lib_crate}",
        file=sys.stderr,
    )
    files = tracked_rs_files(root)
    tracked = set(files)
    arch, os_name, env = rustc_host_target()
    customs = rustflags_cfgs()
    work = args.work or tempfile.mkdtemp(prefix="records-probe-")
    os.makedirs(work, exist_ok=True)
    print(f"probe: workdir {work}", file=sys.stderr)
    try:
        # --- Precheck: the pristine tree must be error-free, so every
        # probe error below is rename-caused (never pre-existing).
        probe_pre = make_probe_tree(root, work, "pre")
        pre_errors = collect_run(probe_pre, cargo, configs)
        if pre_errors:
            for config, code, message, _rendered, spans in pre_errors[:10]:
                where = (
                    f"{spans[0][0]}:{spans[0][1]}" if spans else "no-span"
                )
                print(
                    f"probe: pre-error [{config}] {code} {where} "
                    f"{message[:160]}",
                    file=sys.stderr,
                )
            raise Refusal(
                "probe-tree-not-clean",
                f"{len(pre_errors)} pre-errors (see log)",
            )
        print("probe: precheck clean", file=sys.stderr)
        customs |= build_script_cfgs(work, "p11scope")
        atoms = CfgAtoms(
            arch, os_name, env,
            [features for _name, _flags, features in configs], customs,
        )
        graph = ModuleGraph(root, files, roots, atoms, prefixes)
        reachable = sum(1 for path in files if graph.modules_of(path))
        print(
            f"probe: {reachable}/{len(files)} files reachable",
            file=sys.stderr,
        )
        # Refusal scans first: import rewriting skips R-flagged
        # lines (off/doctest/macro), keeping U and R disjoint.
        r_scan = scan_refusals(root, files, idents, atoms, prefixes)
        r_scan.extend(scan_uncompiled(root, files, graph, idents))
        skip_lines = {(path, number) for path, number, _, _, _ in r_scan}
        print(
            f"probe: {len(r_scan)} refusal rows, "
            f"{len(skip_lines)} skipped lines",
            file=sys.stderr,
        )
        # Pattern consts (silent binding fallback) and separate
        # crates (cargo skips dependents of the broken lib) resolve
        # exactly instead of through the compiler.
        consts = mirrored_const_idents(mirrors, markers, root)
        pattern_rows = scan_pattern_consts(
            root, files, graph, lib_crate, dep_edges, mirrors, markers,
            consts, skip_lines,
        )
        sep_u, sep_r = attribute_separate_crates(
            root, files, graph, lib_crate, dep_edges, mirrors, markers,
            prefixes, skip_lines,
        )
        print(
            f"probe: {len(pattern_rows)} pattern rows, "
            f"{len(sep_u)} separate-U, {len(sep_r)} separate-R",
            file=sys.stderr,
        )
        probe_of = {
            item: probe_name(item.rsplit("::", 1)[-1], index)
            for index, (_old_file, item) in enumerate(mirrors)
        }
        rows = []
        # --- Run A: rename everything, rewrite imports, attribute.
        probe_a = make_probe_tree(root, work, "a")
        applied_a, kinds_a = apply_item_renames(probe_a, mirrors, markers)
        verdicts_a = classify_impl_candidates(
            probe_a, files, mirrors, kinds_a, applied_a
        )
        imports_a = rewrite_resolving_imports(
            probe_a, files, graph, lib_crate, dep_edges, markers, probe_of,
            skip_lines=skip_lines,
        )
        print(
            f"probe: run A {len(applied_a)} renames, "
            f"{len(verdicts_a)} impls, {len(imports_a)} imports",
            file=sys.stderr,
        )
        errors_a = collect_run(probe_a, cargo, configs)
        print(f"probe: run A {len(errors_a)} errors", file=sys.stderr)
        u_a, r_a = attribute_errors(
            probe_a, errors_a, mirrors, markers, False, tracked
        )
        # Import sites are switch entries (they name the item).
        for path, number, item in imports_a:
            u_a.append((path, number, "U", item))
        methods_a = {row for row in u_a if row[2] == "U" and "::" in row[3]}
        # --- Run B: methods only; completes + cross-checks methods.
        probe_b = make_probe_tree(root, work, "b")
        applied_b, kinds_b = apply_item_renames(
            probe_b, mirrors, markers, methods_only=True
        )
        verdicts_b = classify_impl_candidates(
            probe_b, files, mirrors, kinds_b, applied_b
        )
        print(
            f"probe: run B {len(applied_b)} renames, "
            f"{len(verdicts_b)} impls",
            file=sys.stderr,
        )
        errors_b = collect_run(probe_b, cargo, configs)
        print(f"probe: run B {len(errors_b)} errors", file=sys.stderr)
        u_b, r_b = attribute_errors(
            probe_b, errors_b, mirrors, markers, True, tracked
        )
        # Cross-check: run A methods (intact-type receivers only;
        # renamed-type receivers suppress) equal run B methods on
        # unmirrored scopes.
        bare_names = {item for item in bare}
        expect_b = {
            row
            for row in u_b
            if row[2] == "U" and row[3].rsplit("::", 1)[0] not in bare_names
        }
        if methods_a != expect_b:
            only_a = sorted(methods_a - expect_b)[:5]
            only_b = sorted(expect_b - methods_a)[:5]
            raise Refusal(
                "probe-inconsistent",
                f"A-only {only_a} B-only {only_b}",
            )
        rows.extend(u_a)
        rows.extend(row for row in u_b if row[2] == "U")
        rows.extend(r_a)
        rows.extend(r_b)
        rows.extend(r_scan)
        rows.extend(pattern_rows)
        rows.extend(sep_u)
        rows.extend(sep_r)
        for row in sorted(set(rows)):
            if len(row) == 4:
                print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}")
            else:
                print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}")
        print(
            f"probe: emitted {len(set(rows))} rows "
            f"({sum(1 for r in rows if r[2] == 'R')} refusals)",
            file=sys.stderr,
        )
    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
    return 0


# ---------------------------------------------------------------------------
# Fixture subcommands (fast, no cargo): machinery unit tests
# ---------------------------------------------------------------------------

def fixture_roots(files, lib_crate):
    """[(crate, kind, rel)] by path convention (fixtures only)."""
    roots = []
    for path in files:
        base = os.path.basename(path)
        stem = base[:-3] if base.endswith(".rs") else base
        if path == "src/lib.rs" or path == "src/main.rs" or path.endswith("/src/lib.rs"):
            if base == "lib.rs":
                if path == "src/lib.rs":
                    roots.append((lib_crate, "lib", path))
                else:
                    roots.append((stem + "_crate", "lib", path))
            else:
                roots.append((stem, "bin", path))
        elif path.startswith("tests/") and path.count("/") == 1 and base.endswith(".rs"):
            roots.append((stem, "test", path))
        elif path.startswith("examples/") and base.endswith(".rs"):
            roots.append((stem, "example", path))
        elif path.startswith("src/bin/") and base.endswith(".rs"):
            roots.append((stem, "bin", path))
    return sorted(set(roots))


def fixture_atoms(lib_crate="p11scope"):
    """Single-config atoms for fixtures (no features anywhere)."""
    return CfgAtoms("x86_64", "linux", "gnu", [{lib_crate: set()}], set())


def fixture_prefixes(lib_crate="p11scope"):
    """Every fixture file belongs to one package."""
    return [(lib_crate, "")]


def cmd_apply(args):
    """Renames + impl verdicts + import records on a fixture copy."""
    import shutil as _shutil

    work = tempfile.mkdtemp(prefix="probe-apply-")
    try:
        _shutil.copytree(args.root, os.path.join(work, "t"))
        probe = os.path.join(work, "t")
        mirrors = parse_mirrors(rooted(args.root, args.mirrors))
        markers = parse_markers(rooted(args.root, args.callers))
        check_invariants(mirrors, markers)
        files = walk_rs_files(probe)
        atoms = fixture_atoms(args.lib_crate)
        probe_of = {
            item: probe_name(item.rsplit("::", 1)[-1], index)
            for index, (_old_file, item) in enumerate(mirrors)
        }
        if args.methods_only:
            applied, kinds = apply_item_renames(
                probe, mirrors, markers, methods_only=True
            )
        else:
            applied, kinds = apply_item_renames(probe, mirrors, markers)
        for old_file, line, item, new, _ in applied:
            print(f"renamed {old_file}:{line} {item} -> {new}")
        verdicts = classify_impl_candidates(
            probe, files, mirrors, kinds, applied
        )
        for path, line, item, verdict in sorted(verdicts):
            print(f"impl {path}:{line} {item} {verdict}")
        if not args.methods_only:
            roots = fixture_roots(walk_rs_files(args.root), args.lib_crate)
            graph = ModuleGraph(
                args.root, walk_rs_files(args.root), roots, atoms,
                fixture_prefixes(args.lib_crate),
            )
            dep_edges = {
                crate: {args.lib_crate} for crate, _, _ in roots
            }
            records = rewrite_resolving_imports(
                probe, files, graph, args.lib_crate, dep_edges, markers, probe_of
            )
            for path, line, item in sorted(records):
                print(f"import {path}:{line} {item}")
    finally:
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
    return 0


def cmd_parse(args):
    """Attribute canned rustc JSON errors; print rows or refuse."""
    with open(args.errors) as handle:
        payload = json.load(handle)
    mirrors = parse_mirrors(rooted(args.root, args.mirrors))
    markers = parse_markers(rooted(args.root, args.callers))
    errors = [
        ("fixture", code, message, rendered, [tuple(s) for s in spans])
        for code, message, rendered, spans in payload["errors"]
    ]
    tracked = set(walk_rs_files(args.root))
    u_rows, r_rows = attribute_errors(
        args.root, errors, mirrors, markers, payload.get("methods_only", False), tracked
    )
    for row in sorted(set(u_rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}")
    for row in sorted(set(r_rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}")
    return 0


def cmd_scan(args):
    """R scans over a fixture tree; print R rows."""
    files = walk_rs_files(args.root)
    mirrors = parse_mirrors(rooted(args.root, args.mirrors))
    idents = [item.rsplit("::", 1)[-1] for _, item in mirrors]
    atoms = fixture_atoms(args.lib_crate)
    prefixes = fixture_prefixes(args.lib_crate)
    rows = scan_refusals(args.root, files, idents, atoms, prefixes)
    roots = fixture_roots(files, args.lib_crate)
    graph = ModuleGraph(args.root, files, roots, atoms, prefixes)
    rows.extend(scan_uncompiled(args.root, files, graph, idents))
    for row in sorted(set(rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}")
    return 0


def _fixture_graph(args):
    files = walk_rs_files(args.root)
    mirrors = parse_mirrors(rooted(args.root, args.mirrors))
    markers = parse_markers(rooted(args.root, args.callers))
    atoms = fixture_atoms(args.lib_crate)
    prefixes = fixture_prefixes(args.lib_crate)
    roots = fixture_roots(files, args.lib_crate)
    graph = ModuleGraph(args.root, files, roots, atoms, prefixes)
    dep_edges = {crate: {args.lib_crate} for crate, _, _ in roots}
    return files, mirrors, markers, graph, dep_edges, prefixes


def cmd_patterns(args):
    """Pattern-const U rows over a fixture tree."""
    files, mirrors, markers, graph, dep_edges, _ = _fixture_graph(args)
    consts = mirrored_const_idents(mirrors, markers, args.root)
    rows = scan_pattern_consts(
        args.root, files, graph, args.lib_crate, dep_edges, mirrors,
        markers, consts,
    )
    for row in sorted(set(rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}")
    return 0


def cmd_separate(args):
    """Separate-crate rows over a fixture tree."""
    files, mirrors, markers, graph, dep_edges, prefixes = _fixture_graph(args)
    u_rows, r_rows = attribute_separate_crates(
        args.root, files, graph, args.lib_crate, dep_edges, mirrors,
        markers, prefixes,
    )
    for row in sorted(set(u_rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}")
    for row in sorted(set(r_rows)):
        print(f"{row[0]}:{row[1]}:{row[2]}:{row[3]}:{row[4]}")
    return 0


def cmd_resolve(args):
    """Resolve use-path queries against a fixture tree."""
    with open(args.queries) as handle:
        queries = json.load(handle)
    files = walk_rs_files(args.root)
    mirrors = parse_mirrors(rooted(args.root, args.mirrors))
    markers = parse_markers(rooted(args.root, args.callers))
    atoms = fixture_atoms(args.lib_crate)
    roots = fixture_roots(files, args.lib_crate)
    graph = ModuleGraph(
        args.root, files, roots, atoms, fixture_prefixes(args.lib_crate)
    )
    dep_edges = {crate: {args.lib_crate} for crate, _, _ in roots}
    for entry in queries:
        path = entry["file"]
        if "pos" in entry:
            pos = entry["pos"]
        else:
            with open(os.path.join(args.root, path)) as handle:
                text = handle.read()
            starts = line_starts(text)
            pos = starts[entry["line"] - 1]
        hit = resolve_use_path(
            graph, args.lib_crate, dep_edges, path, pos,
            entry["segments"], markers,
        )
        if hit is None:
            print(f"{path} {'::'.join(entry['segments'])} -> None")
        else:
            print(f"{path} {'::'.join(entry['segments'])} -> {hit[0]} {hit[1]}")
    return 0


def cmd_files(args):
    """Print tracked Rust files, one per line (pins `-z` handling)."""
    for path in tracked_rs_files(args.root):
        print(path)
    return 0


def cmd_roots(args):
    """Print metadata roots (golden-roots test input)."""
    cargo = cargo_prefix(args.p11_lock)
    metadata = cargo_metadata(args.root, cargo)
    for crate, kind, rel in workspace_roots(metadata, args.root):
        print(f"{crate} {kind} {rel}")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description="compiler-driven caller inventory")
    parser.add_argument("--root", default=None)
    parser.add_argument("--mirrors", default="src/records/MIRRORS.toml")
    parser.add_argument("--callers", default="src/records/CALLERS.md")
    parser.add_argument("--work", default=None)
    parser.add_argument("--keep-work", action="store_true")
    parser.add_argument("--p11-lock", default=None)
    parser.add_argument("--lib-crate", default="p11scope")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("inventory", help="full probe inventory to stdout")
    apply_p = sub.add_parser("apply", help="renames + verdicts + imports")
    apply_p.add_argument("--methods-only", action="store_true")
    parse_p = sub.add_parser("parse", help="attribute canned rustc JSON errors")
    parse_p.add_argument("--errors", required=True)
    sub.add_parser("scan", help="refusal scans on a fixture tree")
    sub.add_parser("patterns", help="pattern-const rows on a fixture tree")
    sub.add_parser("separate", help="separate-crate rows on a fixture tree")
    resolve_p = sub.add_parser("resolve", help="resolve use-path queries")
    resolve_p.add_argument("--queries", required=True)
    sub.add_parser("files", help="print tracked Rust files")
    sub.add_parser("roots", help="print metadata roots")
    args = parser.parse_args(argv)
    if args.root is None:
        out = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
        )
        args.root = out.stdout.strip() or "."
    if args.p11_lock is None:
        found = shutil.which("p11-lock")
        args.p11_lock = found
    try:
        if args.command == "apply":
            return cmd_apply(args)
        if args.command == "parse":
            return cmd_parse(args)
        if args.command == "scan":
            return cmd_scan(args)
        if args.command == "patterns":
            return cmd_patterns(args)
        if args.command == "separate":
            return cmd_separate(args)
        if args.command == "resolve":
            return cmd_resolve(args)
        if args.command == "files":
            return cmd_files(args)
        if args.command == "roots":
            return cmd_roots(args)
        return cmd_inventory(args)
    except Refusal as refusal:
        print(str(refusal), file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
