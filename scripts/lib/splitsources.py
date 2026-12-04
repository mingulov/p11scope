#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Test-only split-aware source reader for scripts and Python suites.

Mirrors `src/test_support/split_sources.rs` (v0.7.3 wave 1, step 1.1a,
fix 1). `read` concatenates a file with its split children from
`architecture/split-index.tsv`. `production` additionally excludes
tests-out children (resolved structurally from the root's `#[cfg(test)]`
module declarations, never by filename). `item_body` locates one item
by path and returns exactly its source span (attributes through closing
delimiter).

Item paths: `"Name"` (free item), `"kind Name"` (`fn struct enum mod
const static type trait union`), `"impl Type"` (impl blocks),
`"Type::method"` (methods in top-level `impl` blocks). Zero or several
matches raise `AssertionError` naming path, item and locations. Uses,
`extern crate`, macro definitions, trait declarations, associated
consts/types, foreign and raw-ident items never match (fail closed).

Parsing is a fail-closed Rust-item lexer (blank strings/comments/chars,
track brace depth, resolve paths structurally; no indentation guessing):
the `syn` crate is linkable only from Rust, so this stdlib-only mirror
proves equivalence on shared fixtures (same inputs/expected spans as
the Rust `syn` implementation). Unterminated strings/comments/chars,
ambiguous `cfg` on modules, indexed children without root declarations
and malformed index lines all raise naming the file.

The source root is `P11SCOPE_SOURCE_ROOT` when set, else the repository
root derived from this file's location (`scripts/lib/` -> root). A
missing file raises `FileNotFoundError` with its path. Stdlib only.
"""

import os
import re
from pathlib import Path

MOD_TESTS_MARKER = "#[cfg(test)]\nmod tests"
PUB_MOD_TESTS_MARKER = "pub(crate) mod tests"
ITEM_KINDS = (
    "fn", "struct", "enum", "mod", "const", "static", "type",
    "trait", "union",
)

_CACHE: dict = {}
_INDEX: dict | None = None


def source_root() -> Path:
    override = os.environ.get("P11SCOPE_SOURCE_ROOT")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2]


def _parse_index_text(text: str) -> dict:
    index: dict = {}
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "\t" not in line:
            raise AssertionError(
                f"splitsources: malformed architecture/split-index.tsv "
                f"line {number}: {line!r}"
            )
        source, child = line.split("\t", 1)
        index.setdefault(source, []).append(child)
    return index


def split_index() -> dict:
    global _INDEX
    if _INDEX is not None:
        return _INDEX
    path = source_root() / "architecture/split-index.tsv"
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        _INDEX = {}
        return _INDEX
    _INDEX = _parse_index_text(text)
    return _INDEX


def _load_file(relative: str) -> str:
    path = source_root() / relative
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise FileNotFoundError(f"splitsources: missing file {relative}: {error}") from error


def _files_for(path: str) -> list:
    files = [path]
    files.extend(split_index().get(path, []))
    return files


def _join_texts(texts: list) -> str:
    out = ""
    for index, text in enumerate(texts):
        if index > 0 and not out.endswith("\n") and not text.startswith("\n"):
            out += "\n"
        out += text
    return out


def _strip_file_backed_test_mods(text: str) -> str:
    lines = text.split("\n")
    out: list = []
    index = 0
    while index < len(lines):
        trimmed = lines[index].lstrip()
        if trimmed.startswith("#[cfg(test)]") and "mod " in trimmed and trimmed.endswith(";"):
            index += 1
            continue
        if trimmed == "#[cfg(test)]":
            cursor = index + 1
            while cursor < len(lines):
                nxt = lines[cursor].strip()
                if not nxt or nxt.startswith("//") or nxt.startswith("#[path"):
                    cursor += 1
                else:
                    break
            if cursor < len(lines):
                decl = lines[cursor].lstrip()
                is_mod = (
                    decl.startswith("mod ")
                    or decl.startswith("pub mod ")
                    or decl.startswith("pub(crate) mod ")
                    or decl.startswith("pub(super) mod ")
                )
                if is_mod and decl.endswith(";"):
                    index = cursor + 1
                    continue
        out.append(lines[index])
        index += 1
    return "\n".join(out)


def _has_file_backed_test_mod(text: str) -> bool:
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        trimmed = lines[index].lstrip()
        if trimmed.startswith("#[cfg(test)]") and "mod " in trimmed and trimmed.endswith(";"):
            return True
        if trimmed == "#[cfg(test)]":
            cursor = index + 1
            while cursor < len(lines):
                nxt = lines[cursor].strip()
                if not nxt or nxt.startswith("//") or nxt.startswith("#[path"):
                    cursor += 1
                else:
                    break
            if cursor < len(lines):
                decl = lines[cursor].lstrip()
                is_mod = (
                    decl.startswith("mod ")
                    or decl.startswith("pub mod ")
                    or decl.startswith("pub(crate) mod ")
                    or decl.startswith("pub(super) mod ")
                )
                if is_mod and decl.endswith(";"):
                    return True
        index += 1
    return False


def _production_of_one(relative: str, text: str) -> str:
    if MOD_TESTS_MARKER in text:
        head = text.split(MOD_TESTS_MARKER, 1)[0]
    elif PUB_MOD_TESTS_MARKER in text:
        head = text.split(PUB_MOD_TESTS_MARKER, 1)[0]
    else:
        head = text
    stripped = _strip_file_backed_test_mods(head)
    if _has_file_backed_test_mod(stripped):
        raise AssertionError(
            f"splitsources: {relative}: unstripped file-backed test module"
        )
    return stripped


def _blank_rust(relative: str, text: str) -> str:
    """Blank strings/comments/chars to spaces (newlines kept, length kept).

    Handles `//` and nested `/* */` comments, `"..."` (escapes, no bare
    newlines), raw `r"..."`/`r#"..."#`, `b` byte forms and `'x'` chars
    (lifetimes like `'a` are code, not chars). Anything unterminated or
    malformed raises naming the file (fail closed).
    """
    out = list(text)
    i, n = 0, len(text)

    def blank_span(start: int, end: int) -> None:
        for j in range(start, end):
            if out[j] != "\n":
                out[j] = " "

    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank_span(i, end)
            i = end
        elif c == "/" and nxt == "*":
            depth, j = 1, i + 2
            while j < n and depth > 0:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            if depth > 0:
                raise AssertionError(f"splitsources: {relative}: unterminated block comment")
            blank_span(i, j)
            i = j
        elif c == "r" or (c == "b" and nxt == "r"):
            # Raw strings only: r"...", r#"..."#, br"...", br#"..."#.
            # Bare b"..." (byte strings with escapes) falls through to the
            # escape-aware branch below; a lone `r`/`br` prefix that is not
            # followed by `#*"` is ordinary code.
            j = i + (2 if c == "b" else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j >= n or text[j] != '"':
                i += 1
                continue
            j += 1
            closer = '"' + "#" * hashes
            end = text.find(closer, j)
            if end < 0:
                raise AssertionError(f"splitsources: {relative}: unterminated raw string")
            blank_span(i, end + len(closer))
            i = end + len(closer)
        elif c == "'" or (c == "b" and nxt == "'"):
            # `'x'`/`b'x'` chars (blanked) vs `'a` lifetimes (code): a char
            # has content plus a closing quote; otherwise leave it alone.
            start = i
            j = i + (2 if c == "b" else 1)
            if j < n and text[j] == "\\":
                j += 1
                if j < n and text[j] == "u":
                    m = re.match(r"u\{[0-9a-fA-F]{1,6}\}", text[j:])
                    if not m:
                        raise AssertionError(
                            f"splitsources: {relative}: malformed char escape"
                        )
                    j += m.end()
                elif j < n and text[j] != "\n":
                    j += 1
                else:
                    raise AssertionError(
                        f"splitsources: {relative}: malformed char escape"
                    )
            elif j < n and text[j] not in ("'", "\n"):
                j += 1
            else:
                # `''`, `'<newline>` or quote at EOF: cannot be a char, and
                # a lone quote is invalid Rust outside strings/comments.
                if j < n and text[j] == "\n":
                    raise AssertionError(
                        f"splitsources: {relative}: bare newline after quote"
                    )
                i += 1
                continue
            if j >= n or text[j] != "'":
                # No closing quote: a lifetime (`'a`, `'static`); code.
                i += 1
                continue
            blank_span(start, j + 1)
            i = j + 1
        elif c == '"' or (c == "b" and nxt == '"'):
            start = i if c == '"' else i
            j = i + (1 if c == '"' else 2)
            closed = False
            while j < n:
                if text[j] == "\n":
                    raise AssertionError(
                        f"splitsources: {relative}: bare newline in string literal"
                    )
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    closed = True
                    j += 1
                    break
                j += 1
            if not closed:
                raise AssertionError(f"splitsources: {relative}: unterminated string literal")
            blank_span(start, j)
            i = j
        else:
            i += 1
    return "".join(out)


def _normalize_join(directory: str, rel: str) -> str:
    if rel.startswith("/"):
        raise AssertionError(f"splitsources: absolute module path {rel!r} unsupported")
    parts: list = []
    for component in f"{directory}/{rel}".split("/"):
        if component in ("", "."):
            continue
        if component == "..":
            if not parts:
                raise AssertionError(
                    f"splitsources: module path {rel!r} escapes its root"
                )
            parts.pop()
        else:
            parts.append(component)
    return "/".join(parts)


def _plain_mod_candidates(root: str, name: str) -> list:
    if "/" in root:
        directory, filename = root.rsplit("/", 1)
    else:
        directory, filename = "", root
    if filename == "mod.rs":
        base = directory
    elif filename.endswith(".rs"):
        stem = filename[:-3]
        base = f"{directory}/{stem}" if directory else stem
    else:
        raise AssertionError(f"splitsources: {root}: not a Rust file, cannot resolve mod {name}")
    return [f"{base}/{name}.rs", f"{base}/{name}/mod.rs"]


def _child_mod_map(root: str, text: str) -> dict:
    """Map file-backed child modules declared in `root` to is_test.

    Scans blanked code for `mod NAME;` (file-backed; inline `{...}` is
    skipped), associates directly-preceding `#[...]` attributes, resolves
    `#[path]` or standard candidates, and classifies `#[cfg(test)]`
    exactly (anything else cfg-like raises).
    """
    blanked = _blank_rust(root, text)
    original_lines = text.split("\n")
    # Byte offset of each blanked line start (same layout as original).
    starts, offset = [], 0
    for line in blanked.split("\n"):
        starts.append(offset)
        offset += len(line) + 1
    resolved: dict = {}

    def record(child: str, is_test: bool) -> None:
        if child in resolved and resolved[child] != is_test:
            raise AssertionError(
                f"splitsources: {root}: conflicting declarations for child {child}"
            )
        resolved[child] = is_test

    for match in re.finditer(r"(?<![\w#])mod\s+([A-Za-z_]\w*)\s*(;|\{)", blanked):
        name, terminator = match.group(1), match.group(2)
        if terminator != ";":
            continue
        # Walk upward over blank/comment-only (whitespace in blanked) and
        # attribute lines to collect this mod's attributes from original.
        lineno = blanked.count("\n", 0, match.start())
        attrs: list = []
        cursor = lineno - 1
        while cursor >= 0:
            raw = original_lines[cursor].strip() if cursor < len(original_lines) else ""
            blank_line = blanked.split("\n")[cursor].strip() if cursor < len(starts) else ""
            if not blank_line:
                cursor -= 1
                continue
            if raw.startswith("#["):
                attrs.append(raw)
                cursor -= 1
                continue
            break
        attrs.reverse()
        cfgs = [a for a in attrs if re.match(r"#\s*\[\s*cfg(?:_attr)?\b", a)]
        if not cfgs:
            is_test = False
        elif len(cfgs) == 1 and re.fullmatch(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", cfgs[0].strip()):
            is_test = True
        else:
            raise AssertionError(
                f"splitsources: {root}: mod {name}: ambiguous cfg attributes on a module"
            )
        paths = re.findall(r"#\s*\[\s*path\s*=\s*\"([^\"]+)\"\s*\]", " ".join(attrs))
        if len(paths) > 1:
            raise AssertionError(
                f"splitsources: {root}: mod {name}: several #[path] attributes"
            )
        if paths:
            directory = root.rsplit("/", 1)[0] if "/" in root else ""
            record(_normalize_join(directory, paths[0]), is_test)
        else:
            for candidate in _plain_mod_candidates(root, name):
                record(candidate, is_test)
    return resolved


def read(path: str) -> str:
    """Read `path` plus its split children, in listed order."""
    key = f"read:{path}"
    if key in _CACHE:
        return _CACHE[key]
    texts = [_load_file(f) for f in _files_for(path)]
    joined = _join_texts(texts)
    _CACHE[key] = joined
    return joined


def production(path: str) -> str:
    """Read `path` plus its production children, without test modules.

    Tests-out children (resolved structurally from the root's
    `#[cfg(test)]` module declarations) are excluded; every other
    indexed child must be declared or this raises.
    """
    key = f"production:{path}"
    if key in _CACHE:
        return _CACHE[key]
    children = split_index().get(path, [])
    texts = [_production_of_one(path, _load_file(path))]
    if children:
        declared = _child_mod_map(path, _load_file(path))
        for f in children:
            if f not in declared:
                raise AssertionError(
                    f"splitsources: {path}: indexed child {f} has no module declaration in the root"
                )
            if not declared[f]:
                texts.append(_production_of_one(f, _load_file(f)))
    joined = _join_texts(texts)
    _CACHE[key] = joined
    return joined


def _is_rust_ident(name: str) -> bool:
    if not name:
        return False
    if name[0] != "_" and not name[0].isalpha():
        return False
    return all(c == "_" or c.isalnum() for c in name)


def _parse_item_path(item: str):
    """Parse an item path, failing closed. Returns a tag tuple."""
    if not item.strip():
        raise AssertionError("splitsources: empty item path")
    if "::" in item:
        squashed = "".join(item.split())
        parts = squashed.split("::")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise AssertionError(
                f"splitsources: invalid item path {item!r} (want Type::method)"
            )
        ty, method = parts
        if not _is_rust_ident(ty) or not _is_rust_ident(method):
            raise AssertionError(
                f"splitsources: invalid item path {item!r} (bad identifier)"
            )
        return ("method", ty, method)
    words = item.split()
    if len(words) == 1:
        if not _is_rust_ident(words[0]):
            raise AssertionError(
                f"splitsources: invalid item path {item!r} (bad identifier)"
            )
        return ("free", None, words[0])
    if len(words) == 2:
        kind, name = words
        if kind == "impl":
            if not _is_rust_ident(name):
                raise AssertionError(
                    f"splitsources: invalid item path {item!r} (bad identifier)"
                )
            return ("impl", name)
        if kind in ITEM_KINDS:
            if not _is_rust_ident(name):
                raise AssertionError(
                    f"splitsources: invalid item path {item!r} (bad identifier)"
                )
            return ("free", kind, name)
        raise AssertionError(
            f"splitsources: invalid item path {item!r} (unknown kind {kind!r})"
        )
    raise AssertionError(f"splitsources: invalid item path {item!r}")


def _brace_depths(blanked: str) -> list:
    """Brace depth before each byte (blanked code has no braces in
    strings/comments). Unbalanced closers raise (fail closed)."""
    depths, depth = [], 0
    for ch in blanked:
        depths.append(depth)
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                raise AssertionError("splitsources: unbalanced closing brace")
    return depths


def _match_brace(blanked: str, opening: int) -> int:
    """Index just past the `}` matching the `{` at `opening`."""
    if blanked[opening] != "{":
        raise AssertionError("splitsources: brace matcher called off-brace")
    depth = 0
    for i in range(opening, len(blanked)):
        if blanked[i] == "{":
            depth += 1
        elif blanked[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    raise AssertionError("splitsources: unbalanced opening brace")


def _attrs_start(blanked: str, original: str, at: int) -> int:
    """Walk back over attributes and `///` docs from an item keyword.

    Handles same-line `#[...]` (balanced backward, possibly multi-line)
    then scans upward line by line over single-line `#[...]` attributes
    and `///` doc lines (blank and plain-comment lines skipped). Returns
    the start of the first attribute/doc, or `at` when none. `//!` inner
    docs stop the walk (never included); multi-line `#[` starts going
    upward and unbalanced brackets raise (fail closed).
    """
    lines = original.split("\n")
    blank_lines = blanked.split("\n")
    # Same-line `#[...]` ending before `at` (e.g. `#[test] fn foo`).
    i = at
    j = i
    while j > 0 and blanked[j - 1] in (" ", "\t"):
        j -= 1
    if j > 0 and blanked[j - 1] == "]":
        depth, k = 0, j - 1
        while k >= 0:
            if blanked[k] == "]":
                depth += 1
            elif blanked[k] == "[":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        if k < 1 or depth != 0 or blanked[k - 1] != "#":
            raise AssertionError("splitsources: unbalanced attribute brackets")
        i = k - 1
    # Upward line scan above the line holding `i`.
    cursor = blanked.count("\n", 0, i) - 1
    while cursor >= 0:
        raw = lines[cursor] if cursor < len(lines) else ""
        blank_line = blank_lines[cursor] if cursor < len(blank_lines) else ""
        if not blank_line.strip():
            # Blank or comment-only line: include it only when it is a
            # `///` doc line (checked on original); otherwise skip over.
            stripped = raw.lstrip(" \t")
            if stripped.startswith("///") and not stripped.startswith("////"):
                indent = len(raw) - len(raw.lstrip(" \t"))
                line_start = sum(len(x) + 1 for x in lines[:cursor])
                i = line_start + indent
                cursor -= 1
                continue
            if stripped.startswith("//!"):
                return i
            cursor -= 1
            continue
        stripped = raw.strip()
        if stripped.startswith("#["):
            if stripped.count("[") != stripped.count("]"):
                raise AssertionError(
                    "splitsources: multi-line attribute unsupported"
                )
            indent = len(raw) - len(raw.lstrip(" \t"))
            line_start = sum(len(x) + 1 for x in lines[:cursor])
            i = line_start + indent
            cursor -= 1
            continue
        return i
    return i


def _item_end(blanked: str, name_end: int, kind: str) -> int:
    """End offset (exclusive) of the item whose name ends at `name_end`.

    Scans forward tracking all bracket depths from `name_end`. `const`,
    `static` and `type` end at the depth-0 `;` (braces inside values are
    skipped). Every other kind takes a brace body when the depth-0 `{`
    wins; `struct`/`mod` additionally accept a depth-0 `;` declaration,
    while `fn`/`enum`/`trait`/`union`/`impl` without a body raise (fail
    closed: free functions, methods, enums, traits, unions and impl
    blocks always have bodies). Raw identifiers never match (callers
    exclude `r#` via lookbehind).
    """
    depth_paren = depth_brack = depth_brace = 0
    i, n = name_end, len(blanked)
    while i < n:
        ch = blanked[i]
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren -= 1
        elif ch == "[":
            depth_brack += 1
        elif ch == "]":
            depth_brack -= 1
        elif ch == "{":
            if kind in ("const", "static", "type"):
                depth_brace += 1
            elif depth_paren == 0 and depth_brack == 0 and depth_brace == 0:
                return _match_brace(blanked, i)
            else:
                depth_brace += 1
        elif ch == "}":
            if depth_paren == 0 and depth_brack == 0 and depth_brace == 0:
                raise AssertionError("splitsources: enclosing scope closed inside item")
            depth_brace -= 1
        elif ch == ";" and depth_paren == 0 and depth_brack == 0 and depth_brace == 0:
            if kind in ("struct", "mod", "const", "static", "type"):
                return i + 1
            raise AssertionError(f"splitsources: {kind} item without a body")
        i += 1
    raise AssertionError("splitsources: item without body or semicolon")


def _free_matches(blanked: str, original: str, kind, name: str) -> list:
    """`(start, end)` spans of top-level free items called `name`."""
    depths = _brace_depths(blanked)
    kinds = (kind,) if kind else ITEM_KINDS
    spans = []
    for one in kinds:
        pattern = re.compile(
            rf"(?<![\w#]){one}\s+{re.escape(name)}(?![\w#])"
        )
        for match in pattern.finditer(blanked):
            if depths[match.start()] != 0:
                continue
            start = _attrs_start(blanked, original, match.start())
            spans.append((start, _item_end(blanked, match.end(), one)))
    return spans


def _impl_blocks(blanked: str) -> list:
    """`(base_or_None, keyword, body_start, body_end)` for top-level impls."""
    depths = _brace_depths(blanked)
    blocks = []
    for match in re.finditer(r"(?<![\w#])impl\b", blanked):
        if depths[match.start()] != 0:
            continue
        brace = blanked.find("{", match.end())
        semi = blanked.find(";", match.end())
        if brace < 0 or (semi >= 0 and semi < brace):
            continue
        header = blanked[match.end():brace]
        base: str | None = None
        if re.search(r"\bfor\b", header):
            candidate = re.split(r"\bfor\b", header)[-1]
        else:
            candidate = re.split(r"\bwhere\b", header)[0]
            candidate = re.sub(r"<[^<>]*>", "", candidate)
        candidate = candidate.strip().split("::")[-1].strip()
        if re.fullmatch(r"[A-Za-z_]\w*", candidate or ""):
            base = candidate
        blocks.append((base, match.start(), brace, _match_brace(blanked, brace)))
    return blocks


def _method_matches(blanked: str, original: str, ty: str, method: str) -> list:
    """`(start, end)` spans of `method` in `impl` blocks for `ty`."""
    depths = _brace_depths(blanked)
    spans = []
    for base, _, body_start, body_end in _impl_blocks(blanked):
        if base != ty:
            continue
        pattern = re.compile(rf"(?<![\w#])fn\s+{re.escape(method)}(?![\w#])")
        for match in pattern.finditer(blanked, body_start, body_end):
            if depths[match.start()] != 1:
                continue
            start = _attrs_start(blanked, original, match.start())
            spans.append((start, _item_end(blanked, match.end(), "fn")))
    return spans


def _matches_in_file(relative: str, text: str, parsed) -> list:
    """`(line, start, end)` for every match of a parsed path in one file."""
    blanked = _blank_rust(relative, text)
    tag = parsed[0]
    if tag == "free":
        _, kind, name = parsed
        spans = _free_matches(blanked, text, kind, name)
    elif tag == "impl":
        spans = []
        for base, keyword, _, body_end in _impl_blocks(blanked):
            if base != parsed[1]:
                continue
            spans.append((_attrs_start(blanked, text, keyword), body_end))
    else:
        _, ty, method = parsed
        spans = _method_matches(blanked, text, ty, method)
    out = []
    for start, end in spans:
        out.append((text.count("\n", 0, start) + 1, start, end))
    return out


def item_body(path: str, item: str) -> str:
    """Return exactly the source span of one item addressed by path.

    Searches the root plus all direct split children. Zero or several
    matches raise `AssertionError` naming path, item and locations.
    Never returns an empty string for a missing item.
    """
    key = f"item:{path}:{item}"
    if key in _CACHE:
        return _CACHE[key]
    parsed = _parse_item_path(item)
    hits: list = []
    bodies: dict = {}
    for f in _files_for(path):
        text = _load_file(f)
        bodies[f] = text
        for line, start, end in _matches_in_file(f, text, parsed):
            hits.append((f, line, start, end))
    if len(hits) != 1:
        locations = ", ".join(f"{f}:{line}" for f, line, _, _ in hits) or "none"
        raise AssertionError(
            f"splitsources: item_body({path!r}, {item!r}) matched "
            f"{len(hits)} times ({locations}), want exactly once"
        )
    f, _, start, end = hits[0]
    body = bodies[f][start:end]
    _CACHE[key] = body
    return body


def _reset_for_tests() -> None:
    """Clear caches and the parsed index (tests only)."""
    _CACHE.clear()
    global _INDEX
    _INDEX = None
