#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Test-only split-aware source reader for scripts and Python suites.

Mirrors `src/test_support/split_sources.rs` (v0.7.3 wave 1, step 1.1a,
fix 2). `read` concatenates a file with its split children from
`architecture/split-index.tsv` (pure Python: file concatenation only,
no Rust parsing). `production` and `item_body` answer from the
existing Rust `syn` implementation by shelling out to the
`split_sources_tool` test target: one parser authority, exact spans
including visibility and attributes. This module performs no Rust
parsing of its own.

Item paths: `"Name"` (free item), `"kind Name"` (`fn struct enum mod
const static type trait union`), `"impl Type"` (impl blocks),
`"Type::method"` (methods in top-level `impl` blocks). Zero or several
matches raise `AssertionError` naming path, item and locations. Uses,
`extern crate`, macro definitions, trait declarations, associated
consts/types, foreign and raw-ident items never match (fail closed).

The source root is `P11SCOPE_SOURCE_ROOT` when set, else the repository
root derived from this file's location (`scripts/lib/` -> root). A
missing file raises `FileNotFoundError` with its path. Tool failures
(cargo errors, timeouts, truncated or malformed responses) raise
`AssertionError` naming the cause. Stdlib only.
"""

import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_TOOL_TIMEOUT_SECONDS = 600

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


def read(path: str) -> str:
    """Read `path` plus its split children, in listed order."""
    key = f"read:{path}"
    if key in _CACHE:
        return _CACHE[key]
    texts = [_load_file(f) for f in _files_for(path)]
    joined = _join_texts(texts)
    _CACHE[key] = joined
    return joined


def _run_rust_tool(op: str, path: str, item: str | None) -> str:
    """Answer one `production`/`item_body` query from the Rust tool.

    Runs `tests/split_sources_tool.rs` (`print_split_tool`, ignored)
    with the request in the environment and the resolved source root
    made explicit, then slices the length-delimited payload out of
    its stdout. Any failure (cargo errors, timeouts, missing or
    truncated payloads) raises `AssertionError`; a tool-reported
    missing file raises `FileNotFoundError`. Fail closed throughout:
    this function never synthesizes spans.
    """
    root = source_root()
    env = dict(os.environ)
    env["P11SCOPE_SOURCE_ROOT"] = str(root)
    env["P11SCOPE_SPLIT_TOOL_OP"] = op
    env["P11SCOPE_SPLIT_TOOL_PATH"] = path
    if item is None:
        env.pop("P11SCOPE_SPLIT_TOOL_ITEM", None)
    else:
        env["P11SCOPE_SPLIT_TOOL_ITEM"] = item
    env.setdefault("CARGO_BUILD_JOBS", "2")
    command = [
        str(ROOT / "scripts" / "cargo.sh"),
        "+1.99.1",
        "test",
        "--locked",
        "--test",
        "split_sources_tool",
        "print_split_tool",
        "--",
        "--exact",
        "--ignored",
        "--nocapture",
    ]
    try:
        proc = subprocess.run(
            command,
            cwd=str(root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=_TOOL_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as error:
        raise AssertionError(f"splitsources: cannot run Rust split tool: {error}")
    except subprocess.TimeoutExpired as error:
        raise AssertionError(
            f"splitsources: Rust split tool timed out after {error.timeout}s"
        )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        tail = detail[-1500:] if len(detail) > 1500 else detail
        if "missing file" in tail:
            raise FileNotFoundError(f"splitsources: Rust split tool: {tail}")
        raise AssertionError(f"splitsources: Rust split tool failed: {tail}")
    match = re.search(rb"SPLIT-TOOL (\d+)\n", proc.stdout)
    if match is None:
        raise AssertionError("splitsources: Rust split tool response has no payload header")
    size = int(match.group(1))
    payload = proc.stdout[match.end():match.end() + size]
    if len(payload) < size:
        raise AssertionError("splitsources: Rust split tool response truncated")
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise AssertionError(f"splitsources: Rust split tool payload is not UTF-8: {error}")


def production(path: str) -> str:
    """Read `path` plus its production children, without test modules.

    Answered by the Rust `syn` tool (see `_run_rust_tool`). Tests-out
    children are excluded; every other indexed child must be declared
    or this raises.
    """
    key = f"production:{path}"
    if key in _CACHE:
        return _CACHE[key]
    result = _run_rust_tool("production", path, None)
    _CACHE[key] = result
    return result


def item_body(path: str, item: str) -> str:
    """Return exactly the source span of one item addressed by path.

    Answered by the Rust `syn` tool (see `_run_rust_tool`). Searches
    the root plus all direct split children. Zero or several matches
    raise `AssertionError` naming path, item and locations. Never
    returns an empty string for a missing item.
    """
    key = f"item:{path}:{item}"
    if key in _CACHE:
        return _CACHE[key]
    result = _run_rust_tool("item_body", path, item)
    _CACHE[key] = result
    return result


def _reset_for_tests() -> None:
    """Clear caches and the parsed index (tests only)."""
    _CACHE.clear()
    global _INDEX
    _INDEX = None
