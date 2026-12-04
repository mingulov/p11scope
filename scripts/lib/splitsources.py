#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Test-only split-aware source reader for scripts and Python suites.

Mirrors `src/test_support/split_sources.rs` (v0.7.3 wave 1, step 1.1a):
`read` returns a file plus its split children from
`architecture/split-index.tsv` (absent or empty today), `production`
returns the same without test modules, and `item_body` returns the text
after one marker up to the next top-level item, failing on zero or
several matches.

The source root is `P11SCOPE_SOURCE_ROOT` when set, else the repository
root derived from this file's location (`scripts/lib/` -> root). A
missing file raises `FileNotFoundError` with its path. Stdlib only.
"""

import os
from pathlib import Path

MOD_TESTS_MARKER = "#[cfg(test)]\nmod tests"
PUB_MOD_TESTS_MARKER = "pub(crate) mod tests"
NEXT_ITEM_MARKERS = (
    "\nfn ",
    "\nimpl",
    "\nmod ",
    "\nstruct ",
    "\nenum ",
    "\nconst ",
    "\nstatic ",
    "\ntype ",
    "\nuse ",
    "\n#[",
)

_CACHE: dict = {}
_INDEX: dict | None = None


def source_root() -> Path:
    override = os.environ.get("P11SCOPE_SOURCE_ROOT")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2]


def split_index() -> dict:
    global _INDEX
    if _INDEX is not None:
        return _INDEX
    index: dict = {}
    path = source_root() / "architecture/split-index.tsv"
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        _INDEX = index
        return index
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "\t" not in line:
            continue
        source, child = line.split("\t", 1)
        index.setdefault(source, []).append(child)
    _INDEX = index
    return index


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
            while cursor < len(lines) and lines[cursor].lstrip().startswith("#[path"):
                cursor += 1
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
    joined = "\n".join(out)
    return joined


def _production_of_one(text: str) -> str:
    if MOD_TESTS_MARKER in text:
        head = text.split(MOD_TESTS_MARKER, 1)[0]
    elif PUB_MOD_TESTS_MARKER in text:
        head = text.split(PUB_MOD_TESTS_MARKER, 1)[0]
    else:
        head = text
    return _strip_file_backed_test_mods(head)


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
    """Read `path` plus its children, without test modules."""
    key = f"production:{path}"
    if key in _CACHE:
        return _CACHE[key]
    texts = [_production_of_one(_load_file(f)) for f in _files_for(path)]
    joined = _join_texts(texts)
    _CACHE[key] = joined
    return joined


def item_body(path: str, item: str) -> str:
    """Return the text after one `item` marker up to the next item.

    Fails with `AssertionError` on zero or several matches, naming the
    path, item and count. Never returns an empty string for a missing
    item.
    """
    key = f"item:{path}:{item}"
    if key in _CACHE:
        return _CACHE[key]
    hits: list = []
    texts: dict = {}
    for f in _files_for(path):
        text = _load_file(f)
        texts[f] = text
        start = 0
        while True:
            at = text.find(item, start)
            if at < 0:
                break
            hits.append((f, at))
            start = at + 1
    if len(hits) != 1:
        raise AssertionError(
            f"splitsources: item_body({path!r}, {item!r}) matched "
            f"{len(hits)} times, want exactly once"
        )
    f, at = hits[0]
    tail = texts[f][at + len(item):]
    end = len(tail)
    for marker in NEXT_ITEM_MARKERS:
        offset = tail.find(marker)
        if offset >= 0:
            end = min(end, offset)
    body = tail[:end]
    _CACHE[key] = body
    return body


def _reset_for_tests() -> None:
    """Clear caches and the parsed index (tests only)."""
    _CACHE.clear()
    global _INDEX
    _INDEX = None
