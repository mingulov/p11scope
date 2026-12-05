#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Test-only split-aware source reader for scripts and Python suites.

Mirrors `src/test_support/split_sources.rs` (v0.7.3 readers-r1).
`read` concatenates a file with every file whose header chain leads to
it, in path order (pure Python: header scan plus file concatenation,
no Rust parsing). `production` and `item_body` answer from the
existing Rust `syn` implementation by shelling out to the
`split_sources_tool` test target: one parser authority, exact spans
including visibility and attributes. This module performs no Rust
parsing of its own. `is_child` reports whether a file carries a
parent header.

Item paths: `"Name"` (free item), `"kind Name"` (`fn struct enum mod
const static type trait union`), `"impl Type"` (impl blocks),
`"Type::method"` (methods in top-level `impl` blocks). Zero or several
matches raise `AssertionError` naming path, item and locations. Uses,
`extern crate`, macro definitions, trait declarations, associated
consts/types, foreign and raw-ident items never match (fail closed).

The source root is `P11SCOPE_SOURCE_ROOT` when set, else the repository
root derived from this file's location (`scripts/lib/` -> root). A
missing file raises `FileNotFoundError` with its path. Conflicting or
empty parent headers raise `AssertionError` naming the file. Tool
failures (cargo errors, timeouts, truncated or malformed responses)
raise `AssertionError` naming the cause. Stdlib only.

Header scans read a 4 KiB prefix of each `.rs` file under the root's
directory (recursive, symlink-safe: symlinks are never followed).
Header validity (form, existing parent, declaration) is enforced by
movecheck at split time; the twin suites catch drift on covered
targets.
"""

import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_TOOL_TIMEOUT_SECONDS = 600
_HEADER_SCAN_BYTES = 4096
_HEADER_SCAN_LINES = 10

_CACHE: dict = {}


def source_root() -> Path:
    override = os.environ.get("P11SCOPE_SOURCE_ROOT")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2]


def _key(kind: str, *parts: str) -> str:
    """Cache key namespaced by the current source root, so callers
    that switch roots cannot observe each other's entries."""
    return "\n".join([str(source_root()), kind, *parts])


def parse_split_parent(rel: str, head: str) -> str | None:
    """The parent a file header claims: the value of the first doc line
    that names a parent, among the first lines. A second line naming a
    different parent, or an empty parent, raises (fail closed)."""
    found = None
    for line in head.splitlines()[:_HEADER_SCAN_LINES]:
        rest = line.strip()
        if not rest.startswith("//!"):
            continue
        rest = rest[len("//!"):].strip()
        if not rest.startswith("split-from:"):
            continue
        parent = rest[len("split-from:"):].strip()
        if not parent:
            raise AssertionError(f"splitsources: {rel}: empty split-from parent")
        if found is None:
            found = parent
        elif found != parent:
            raise AssertionError(
                f"splitsources: {rel}: conflicting split-from parents "
                f"{found!r} and {parent!r}"
            )
    return found


def header_parent_at(root: Path, rel: str) -> str | None:
    """The parent claimed by one file's header, if any. Reads only a
    prefix (headers live at the top); a partial trailing line cut by
    the cap is dropped."""
    try:
        with open(root / rel, "rb") as handle:
            head = handle.read(_HEADER_SCAN_BYTES)
    except OSError as error:
        raise AssertionError(f"splitsources: cannot open {rel}: {error}") from error
    text = head.decode("utf-8", errors="replace")
    if len(head) == _HEADER_SCAN_BYTES and not text.endswith("\n"):
        cut = text.rfind("\n")
        text = text[: cut + 1] if cut >= 0 else ""
    return parse_split_parent(rel, text)


def scan_dir_at(root: Path, directory: str) -> list:
    """Every `(file, parent)` pair claimed under `directory`
    (recursive, sorted). Only regular `.rs` files are inspected;
    symlinked directories are never descended into, and `target/`
    and `.git/` are skipped (build output and version control never
    hold split sources). A missing directory scans empty; an
    existing but unreadable directory raises instead of silently
    dropping children."""
    found: list = []
    stack = [directory]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(root / current) as iterator:
                entries = sorted(iterator, key=lambda e: e.name)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise AssertionError(f"splitsources: cannot scan {current}: {error}")
        for entry in entries:
            rel = entry.name if not current else f"{current}/{entry.name}"
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in ("target", ".git"):
                        continue
                    stack.append(rel)
                elif entry.is_file(follow_symlinks=False) and rel.endswith(".rs"):
                    parent = header_parent_at(root, rel)
                    if parent is not None:
                        found.append((rel, parent))
            except OSError as error:
                raise AssertionError(f"splitsources: cannot scan {rel}: {error}")
    found.sort()
    return found


def scan_cached(directory: str) -> list:
    """Cached scan of one directory for the current root."""
    key = _key("scan", directory)
    if key not in _CACHE:
        _CACHE[key] = scan_dir_at(source_root(), directory)
    return list(_CACHE[key])


def scan_dir_of(path: str) -> str:
    """The directory whose headers decide the children of `path`."""
    head, slash, _ = path.rpartition("/")
    return head if slash else ""


def descendants_of(path: str, pairs: list) -> tuple:
    """The files of `path`: `path` itself plus every file whose header
    chain leads to it, path first and the rest in path order, with
    each descendant's direct parent. Cycle-safe: every file is
    visited once."""
    children: dict = {}
    for file, parent in pairs:
        children.setdefault(parent, []).append(file)
    for files in children.values():
        files.sort()
    parent_of: dict = {}
    seen = {path}
    stack = [path]
    while stack:
        current = stack.pop()
        for file in children.get(current, []):
            if file not in seen:
                seen.add(file)
                parent_of[file] = current
                stack.append(file)
    files = sorted(parent_of)
    files.insert(0, path)
    return files, parent_of


def _load_file(relative: str) -> str:
    path = source_root() / relative
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise FileNotFoundError(f"splitsources: missing file {relative}: {error}") from error


def _files_for(path: str) -> list:
    files, _ = descendants_of(path, scan_cached(scan_dir_of(path)))
    return files


def _join_texts(texts: list) -> str:
    out = ""
    for index, text in enumerate(texts):
        if index > 0 and not out.endswith("\n") and not text.startswith("\n"):
            out += "\n"
        out += text
    return out


def read(path: str) -> str:
    """Read `path` plus every file whose header chain leads to it, in
    path order."""
    key = _key("read", path)
    if key in _CACHE:
        return _CACHE[key]
    texts = [_load_file(f) for f in _files_for(path)]
    joined = _join_texts(texts)
    _CACHE[key] = joined
    return joined


def is_child(path: str) -> bool:
    """True when `path` is a split child: its header names a parent."""
    return header_parent_at(source_root(), path) is not None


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
    children are excluded; every other claimed child must be declared
    or this raises.
    """
    key = _key("production", path)
    if key in _CACHE:
        return _CACHE[key]
    result = _run_rust_tool("production", path, None)
    _CACHE[key] = result
    return result


def item_body(path: str, item: str) -> str:
    """Return exactly the source span of one item addressed by path.

    Answered by the Rust `syn` tool (see `_run_rust_tool`). Searches
    the root plus every file whose header chain leads to it. Zero or
    several matches raise `AssertionError` naming path, item and
    locations. Never returns an empty string for a missing item.
    """
    key = _key("item", path, item)
    if key in _CACHE:
        return _CACHE[key]
    result = _run_rust_tool("item_body", path, item)
    _CACHE[key] = result
    return result


def _reset_for_tests() -> None:
    """Clear caches (tests only)."""
    _CACHE.clear()
