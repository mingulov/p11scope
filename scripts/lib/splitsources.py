#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Test-only split-aware source reader for scripts and Python suites.

Mirrors `src/test_support/split_sources.rs` (v0.7.3 readers-r1).
`read` concatenates a file with every file whose header chain leads to
it, in path order, after the Rust `syn` tool validates the child
graph: a declared child that is missing, an undeclared header child,
or an unresolvable `#[path]` raises `ChildGraphError` naming its
kind. `read_ordered` and `production_ordered` concatenate in
declaration order instead: the defined cross-file order for
positional consumers. `production`, `item_body` and `test_ids` answer from the
same Rust `syn` implementation by shelling out to the detached
`crates/devtools/split-tool` binary: one parser authority, exact spans
including visibility and attributes. This module performs no Rust
parsing of its own.

Item paths: `"Name"` (free item), `"kind Name"` (`fn struct enum mod
const static type trait union`), `"impl Type"` (impl blocks),
`"Type::method"` (methods in top-level `impl` blocks). Zero or several
matches raise a typed `ItemLookupError` naming path, item and
locations. Uses, `extern crate`, macro definitions, trait
declarations, associated consts/types, foreign and raw-ident items
never match (fail closed). `items` and `production_items` enumerate
every matchable item in declaration order with its inner body.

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

import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_TOOL_TIMEOUT_SECONDS = 600
# Detached tool crate: builds syn + serde_json only, never the product
# library (the old `cargo test --test split_sources_tool` cold-built it).
_TOOL_MANIFEST = ROOT / "crates" / "devtools" / "split-tool" / "Cargo.toml"
_HEADER_SCAN_BYTES = 4096
_HEADER_SCAN_LINES = 10

_CACHE: dict = {}


class ChildGraphError(AssertionError):
    """Typed child-graph failure: `kind` is one of `missing_child`
    (a declared child resolves to no file), `undeclared_child` (a
    header claims a child its direct parent never declares) or
    `unresolvable_path` (a `#[path]` attribute names no file).
    `detail` names the file and declaration; tests decide on `kind`."""

    def __init__(self, kind: str, detail: str = "") -> None:
        super().__init__(f"splitsources: child graph invalid: {kind}: {detail}")
        self.kind = kind
        self.detail = detail


_CHILD_GRAPH_KINDS = frozenset(
    {"missing_child", "undeclared_child", "unresolvable_path", "missing_file"}
)
_CHILD_GRAPH_RE = re.compile(r"child graph invalid: (\w+): (.*)")


class ItemLookupError(AssertionError):
    """Typed item-lookup failure: `kind` is `not_found` (the item is
    absent) or `ambiguous` (several items match). `detail` names the
    path, item and match locations; tests decide on `kind`."""

    def __init__(self, kind: str, detail: str = "") -> None:
        super().__init__(f"splitsources: item lookup invalid: {kind}: {detail}")
        self.kind = kind
        self.detail = detail


_ITEM_LOOKUP_KINDS = frozenset({"not_found", "ambiguous"})
_ITEM_LOOKUP_RE = re.compile(r"item lookup invalid: (\w+): (.*)")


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


def named_owner(path: str, named) -> str:
    """The nearest of the `named` files `path` was split out of (itself
    included), by header chain; `path` when there is none."""
    parents = dict(scan_cached("src"))
    current, seen = path, set()
    while current not in named:
        if current in seen:
            raise AssertionError(f"splitsources: {path}: split-from headers form a cycle")
        seen.add(current)
        if current not in parents:
            return path
        current = parents[current]
    return current


_PART_RE = re.compile(
    r'^[ \t]*include!\("([^"\n]+/part_[0-9]+\.rs)"\);[ \t]*(?:\n|\Z)', re.M)
_PATHED_VIS_RE = re.compile(r"pub\(in crate::[A-Za-z0-9_:]*\)")


def _load_file(relative: str) -> str:
    """One file as `load_joined` of the Rust reader reads it: generated
    `include!` parts back in place, and in a split child a path
    visibility spelled `pub(super)`."""
    try:
        text = join_parts(source_root(), relative)
    except FileNotFoundError as error:
        raise FileNotFoundError(f"splitsources: missing file {relative}: {error}") from error
    if parse_split_parent(relative, text) is not None:
        text = _PATHED_VIS_RE.sub("pub(super)", text)
    return text


def part_targets(text: str) -> list:
    """The generated parts `text` includes, as written (relative to the
    file's own directory)."""
    return _PART_RE.findall(text)


def join_parts(root: Path, relative: str) -> str:
    """One file under `root` with its generated `include!` parts put
    back in place, and nothing else: no split children, no tool. For
    scripts that read a fixture tree or a driver of their own."""

    def body(match: re.Match) -> str:
        part = join_parts(root, os.path.join(os.path.dirname(relative), match.group(1)))
        return part if part.endswith("\n") else part + "\n"

    text = (Path(root) / relative).read_text(encoding="utf-8")
    return _PART_RE.sub(body, text)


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


def _raise_for_child_graph(tail: str) -> None:
    """Raise a typed `ChildGraphError` for a tool-reported graph
    failure, if `tail` carries the typed marker from the Rust side.
    Unknown markers fall through to the caller's generic failure."""
    match = _CHILD_GRAPH_RE.search(tail)
    if match is not None and match.group(1) in _CHILD_GRAPH_KINDS:
        kind, detail = match.group(1), match.group(2).strip()
        if kind == "missing_file":
            raise FileNotFoundError(f"splitsources: missing file {detail}")
        raise ChildGraphError(kind, detail)


def _raise_for_item_lookup(tail: str) -> None:
    """Raise a typed `ItemLookupError` for a tool-reported lookup
    failure, if `tail` carries the typed marker from the Rust side.
    Unknown markers fall through to the caller's generic failure."""
    match = _ITEM_LOOKUP_RE.search(tail)
    if match is not None and match.group(1) in _ITEM_LOOKUP_KINDS:
        raise ItemLookupError(match.group(1), match.group(2).strip())


def validate_child_graph(path: str) -> list:
    """The validated files of `path` (root first, path order).

    Answered by the Rust `syn` tool (`validate` op, JSON payload):
    the single authority for module declarations. Raises
    `ChildGraphError` (typed by `kind`) when a declared child is
    missing, a header child is undeclared, or a `#[path]` does not
    resolve; raises `FileNotFoundError` when `path` itself is
    missing. Anything else (tool errors, malformed payloads) raises
    `AssertionError`: fail closed, never a partial file list.
    """
    key = _key("validate", path)
    if key not in _CACHE:
        payload = _run_rust_tool("validate", path, None)
        try:
            decoded = json.loads(payload)
        except ValueError as error:
            raise AssertionError(
                f"splitsources: Rust split tool validate response is not JSON: {error}"
            )
        if not isinstance(decoded, dict) or "ok" not in decoded:
            raise AssertionError(
                "splitsources: Rust split tool validate response has no verdict"
            )
        if not decoded["ok"]:
            error = decoded.get("error", {})
            kind = error.get("kind", "") if isinstance(error, dict) else ""
            detail = error.get("detail", "") if isinstance(error, dict) else ""
            if kind not in _CHILD_GRAPH_KINDS:
                raise AssertionError(
                    f"splitsources: Rust split tool validate error has unknown kind: {kind!r}"
                )
            if kind == "missing_file":
                raise FileNotFoundError(f"splitsources: missing file {detail}")
            raise ChildGraphError(kind, detail)
        files = decoded.get("files", [])
        if (
            not isinstance(files, list)
            or not files
            or not all(isinstance(f, str) for f in files)
        ):
            raise AssertionError(
                "splitsources: Rust split tool validate file list is malformed"
            )
        _CACHE[key] = list(files)
    return list(_CACHE[key])


def read(path: str) -> str:
    """Read `path` plus every file whose header chain leads to it, in
    path order. Answered by the Rust `syn` tool (`read` op), which
    validates the child graph first: anything unresolved raises a
    typed `ChildGraphError` instead of returning partial text. Files
    with no split children and no `mod` token at all are returned
    literally without invoking cargo (byte-identical to the tool
    output; keeps `--self-test` fast paths cargo-free). Any `mod`
    token routes to the tool even when no header child exists: the
    header scan cannot see a declared-but-missing child or an
    unresolvable `#[path]`, so only the tool can fail closed on
    them. The token check is routing-only (never a verdict): files
    that merely mention `mod` take the slow path and still get the
    tool's authoritative answer. `P11SCOPE_SPLIT_TOOL=off` (frozen
    scratch trees with no toolchain only) answers from the header
    chain without validation; real runs must leave the tool on."""
    key = _key("read", path)
    if key in _CACHE:
        return _CACHE[key]
    text = _load_file(path)
    if "mod" not in text and _files_for(path) == [path]:
        _CACHE[key] = text
        return text
    if os.environ.get("P11SCOPE_SPLIT_TOOL") == "off":
        result = _join_texts([_load_file(each) for each in _files_for(path)])
        _CACHE[key] = result
        return result
    result = _run_rust_tool("read", path, None)
    _CACHE[key] = result
    return result


def _run_rust_tool(op: str, path: str, item: str | None) -> str:
    """Answer one `production`/`item_body`/`validate` query from the Rust tool.

    Runs the detached `crates/devtools/split-tool` binary (the same
    dispatch as `tests/split_sources_tool.rs`) with the request in
    the environment and the resolved source root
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
        "run",
        "--locked",
        "--quiet",
        "--manifest-path",
        str(_TOOL_MANIFEST),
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
        _raise_for_child_graph(tail)
        _raise_for_item_lookup(tail)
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


def read_ordered(path: str) -> str:
    """Read `path` concatenated in declaration order (see the Rust
    `read_ordered`): the defined cross-file order for positional
    consumers. Answered by the Rust `syn` tool, like `production`."""

    key = _key("read_ordered", path)
    if key not in _CACHE:
        _CACHE[key] = _run_rust_tool("read_ordered", path, None)
    return _CACHE[key]


def production_ordered(path: str) -> str:
    """Read `path` plus its production children, without test
    modules, concatenated in declaration order. Answered by the Rust
    `syn` tool, like `production`."""

    key = _key("production_ordered", path)
    if key not in _CACHE:
        _CACHE[key] = _run_rust_tool("production_ordered", path, None)
    return _CACHE[key]


def item_body(path: str, item: str) -> str:
    """Return exactly the source span of one item addressed by path.

    Answered by the Rust `syn` tool (see `_run_rust_tool`). Searches
    the root plus every file whose header chain leads to it. Zero or
    several matches raise a typed `ItemLookupError` naming path, item
    and locations. Never returns an empty string for a missing item.
    """
    key = _key("item", path, item)
    if key in _CACHE:
        return _CACHE[key]
    result = _run_rust_tool("item_body", path, item)
    _CACHE[key] = result
    return result


def test_ids(path: str):
    """Static libtest ids of one integration-test file, or `None`.

    Answered by the Rust tool (`test_ids` op, JSON payload): a sorted
    list of ids (`name` or `mod::name`) when the file's shape is fully
    decidable, `None` when it refuses (cfg gates, file-backed `mod`,
    item macros, generated tests). `None` is never a verdict: callers
    must fall back to a real listing. Tool failures raise
    `AssertionError`.
    """
    key = _key("test_ids", path)
    if key not in _CACHE:
        payload = _run_rust_tool("test_ids", path, None)
        try:
            decoded = json.loads(payload)
        except ValueError as error:
            raise AssertionError(
                f"splitsources: Rust split tool test_ids response is not JSON: {error}"
            )
        if not isinstance(decoded, dict) or not isinstance(decoded.get("ok"), bool):
            raise AssertionError("splitsources: Rust split tool test_ids response has no verdict")
        if decoded["ok"]:
            ids = decoded.get("ids")
            if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                raise AssertionError("splitsources: Rust split tool test_ids list is malformed")
            _CACHE[key] = list(ids)
        else:
            _CACHE[key] = None
    value = _CACHE[key]
    return None if value is None else list(value)


def _decode_items(payload: str, op: str) -> list:
    """Decode an `items`/`production_items` tool payload: a JSON array
    of `{"name","kind","ty","file","line","body"}` dicts. Anything
    else raises `AssertionError` (fail closed, never partial items)."""
    try:
        decoded = json.loads(payload)
    except ValueError as error:
        raise AssertionError(
            f"splitsources: Rust split tool {op} response is not JSON: {error}"
        )
    if not isinstance(decoded, list) or not all(
        isinstance(entry, dict)
        and isinstance(entry.get("name"), str)
        and isinstance(entry.get("kind"), str)
        and (entry.get("ty") is None or isinstance(entry.get("ty"), str))
        and isinstance(entry.get("file"), str)
        and isinstance(entry.get("line"), int)
        and isinstance(entry.get("body"), str)
        for entry in decoded
    ):
        raise AssertionError(
            f"splitsources: Rust split tool {op} response is malformed"
        )
    return decoded


def items(path: str) -> list:
    """Every matchable item of `path` in declaration order.

    Answered by the Rust `syn` tool (`items` op, JSON payload): the
    single authority for item spans. Each entry carries its bare
    `name`, `kind` token, optional `ty` (impl blocks and methods),
    `file`, physical `line`, and inner `body` (block statements,
    fields, members, or initializer). File-backed `mod x;`
    declarations never enumerate (no matchable content).
    """
    key = _key("items", path)
    if key not in _CACHE:
        _CACHE[key] = _decode_items(_run_rust_tool("items", path, None), "items")
    return [dict(entry) for entry in _CACHE[key]]


def production_items(path: str) -> list:
    """Every matchable item of the production view of `path`.

    Answered by the Rust `syn` tool (`production_items` op): like
    `items`, but test-gated children and all their descendants
    contribute nothing, and each kept file contributes the items of
    its production-stripped text (lines are chunk-relative there).
    """
    key = _key("production_items", path)
    if key not in _CACHE:
        _CACHE[key] = _decode_items(
            _run_rust_tool("production_items", path, None), "production_items"
        )
    return [dict(entry) for entry in _CACHE[key]]


def _reset_for_tests() -> None:
    """Clear caches (tests only)."""
    _CACHE.clear()
