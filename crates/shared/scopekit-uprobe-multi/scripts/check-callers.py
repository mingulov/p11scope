#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Closed canonical uprobe-multi owner and external caller inventory.

The owned rows resolve to the canonical Rust declarations; the caller
rows match each external hit once, including enclosed symbols. Retired
source, mirror metadata, and legacy Rust/Cargo wiring fail closed.
Use [--emit-records] ROOT [--crate-dir DIR] (or CARGO_MANIFEST_DIR).
The machine verdict has stable typed failures and exact counts.
"""

import os
import re
import sys
import tomllib
from pathlib import Path

CANON_DIR = "crates/shared/scopekit-uprobe-multi"
OWNER_FILE = f"{CANON_DIR}/src/lib.rs"
PACKAGE = "scopekit-uprobe-multi"
PATTERN = re.compile(rb"\bscopekit[-_]uprobe[-_]multi\b")
LEGACY = re.compile(rb"\b(p11scope[-_]bpf[-_]multi|crates/bpf-multi)\b")
MARKER_RE = re.compile(r"`([^`]*):(\d+)`")
TICKED_RE = re.compile(r"`([^`]*)`")
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*$")
PATH_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")
SYMBOL_RE = re.compile(r"<top>|[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")
MACHINE_PREFIX = "@@@"

DISPOSITIONS = ("OWNED", "SERVED", "LIST", "SCRIPT", "PROSE")
KINDS = ("use", "path", "comment", "manifest", "lock", "list", "script", "prose")
KIND_DISPOSITION = {
    "use": "SERVED",
    "path": "SERVED",
    "comment": "PROSE",
    "manifest": "LIST",
    "lock": "LIST",
    "list": "LIST",
    "script": "SCRIPT",
    "prose": "PROSE",
}
LIST_PATHS = frozenset({
    "tests/artifact_contracts.rs",
    "tests/release_compiler_contracts.rs",
    "scripts/release-notices.py",
    "architecture/crates.toml",
    "architecture/size-exceptions.d/m2-v081-m2-a5-uprobe-multi.toml",
    "scripts/dev/enumerate-test-paths.py",
    "scripts/dev/regenerate-reader-inventory.py",
    "tests/workspace_contracts/checks_size.rs",
    "tests/workspace_contracts/twins_scope.rs",
    "crates/shared/scopekit-heldfile/tests/scan_safe_open.py",
    "crates/shared/scopekit-identity/scripts/check-callers.py",
    "crates/shared/scopekit-procfs/scripts/mutation-sweep.py",
    "crates/shared/scopekit-hostenv/scripts/callers_scan.py",
})
PROSE_PATHS = frozenset({
    "scripts/measure-verifier-headroom.py",
    "third-party/README.md",
    "architecture/reports/curated-clippy-counts.md",
    "architecture/reports/tail-list.md",
    "architecture/reports/unused-dependencies-machete.md",
    "crates/shared/scopekit-hostenv/CALLERS.md",
    "crates/shared/scopekit-procfs/CALLERS.md",
    "scripts/dev/split-targets.txt",
})
SCRIPT_PATHS = frozenset({
    "scripts/qualify-release-matrix.sh",
    "scripts/ci/split-proof.sh",
})

SKIP_SEGMENTS = frozenset({".git", "target", "__pycache__"})
# Generated trees never inventoried. The lane's own crate directory is
# excluded separately as an exact, cargo-sourced allowlist entry: every
# sibling shared crate is scanned normally.
SKIP_PREFIXES = ("third-party/src/",)


def split_row(text):
    """Split a CALLERS.md table row on unescaped pipes."""
    cells = []
    escaped = False
    chars = []
    for char in text:
        if escaped:
            chars.append(char)
            escaped = False
        elif char == "\\":
            chars.append(char)
            escaped = True
        elif char == "|":
            cells.append("".join(chars).replace("\\|", "|").strip())
            chars = []
        else:
            chars.append(char)
    cells.append("".join(chars).replace("\\|", "|").strip())
    if cells and cells[0] == "":
        cells.pop(0)
    if cells and cells[-1] == "":
        cells.pop()
    return cells


def is_clean_relative(path):
    if not path or path.startswith("/") or "//" in path or path.endswith("/"):
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


def has_control_chars(text):
    return any(ord(char) < 32 and char not in ("\t",) for char in text)


def sanitize(detail):
    return detail.replace("\n", "?").replace("\r", "?").replace("\t", "?")


def iter_files(root, crate_rel, failures):
    """Every hit line as (relpath, lineno, text), failing closed.

    Explicit recursive scan (never `Path.rglob`, which suppresses
    directory scan errors): an unreadable directory or file is a typed
    refusal. Only the lane's own crate directory (exact allowlist
    entry, repo-relative with a trailing slash) plus generated trees
    are excluded; sibling shared crates are scanned normally.
    """
    skip_prefixes = (crate_rel, *SKIP_PREFIXES)
    allow = crate_rel.rstrip("/")

    def excluded(rel):
        return (
            any(part in SKIP_SEGMENTS for part in rel.split("/"))
            or rel == allow
            or rel.startswith(skip_prefixes)
        )

    def unreadable(rel, error):
        failures.append(("unreadable-file", f"{rel}: {error}"))

    hits = []
    stack = [root]
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as entries:
                children = sorted(entries, key=lambda entry: entry.name)
        except OSError as error:
            rel = directory.relative_to(root).as_posix()
            failures.append(("unreadable-dir", f"{rel}: {error}"))
            continue
        for entry in children:
            rel = Path(entry.path).relative_to(root).as_posix()
            if has_control_chars(rel):
                failures.append(("bad-path", f"control characters: {sanitize(rel)}"))
                continue
            if excluded(rel):
                continue
            try:
                is_link = entry.is_symlink()
                is_dir = entry.is_dir(follow_symlinks=False) if not is_link else False
                is_file = (
                    entry.is_file(follow_symlinks=False)
                    if not is_link and not is_dir
                    else False
                )
            except OSError as error:
                unreadable(rel, f"entry stat: {error}")
                continue
            if is_link:
                failures.append(("symlink-found", f"not followed: {rel}"))
                continue
            if is_dir:
                stack.append(Path(entry.path))
                continue
            if not is_file:
                continue
            try:
                raw = Path(entry.path).read_bytes()
            except OSError as error:
                unreadable(rel, error)
                continue
            wire_file = rel.endswith((".rs", "Cargo.toml", "Cargo.lock"))
            for lineno, line in enumerate(raw.split(b"\n"), start=1):
                if wire_file and LEGACY.search(line):
                    failures.append(("legacy-reference", f"{rel}:{lineno}: retired dependency or import"))
                if PATTERN.search(line):
                    hits.append((rel, lineno, line.decode("utf-8", errors="replace")))
    return hits


def kind_of(path, text):
    """The kind a hit line takes, or None when it takes none."""
    if path.endswith("Cargo.toml"):
        return "manifest"
    if path == "Cargo.lock":
        return "lock"
    if path in LIST_PATHS:
        return "list"
    if path in SCRIPT_PATHS:
        return "script"
    if path in PROSE_PATHS:
        return "prose"
    if re.match(r"\s*(pub\s+)?use\s+scopekit_uprobe_multi\b", text):
        return "use"
    stripped = text.strip()
    if path.endswith(".rs") and (
        stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    ):
        return "comment"
    if "scopekit_uprobe_multi::" in text:
        return "path"
    return "prose" if path.endswith(".md") else None


def declares(lines, lineno, name):
    """Whether the 1-based line declares the item (top-level or method).

    Deep paths (more than one `::`) are never declared: callers refuse
    them with a typed code before reaching the two-part split, and this
    guard keeps the split itself total.
    """
    if lineno < 1 or lineno > len(lines):
        return False
    if name.count("::") > 1:
        return False
    text = lines[lineno - 1]
    if "::" in name:
        scope, bare = name.split("::")
        if not re.match(rf"\s*(pub\s+)?fn\s+{re.escape(bare)}\b", text):
            return False
        impl = next(
            (
                lines[i]
                for i in range(lineno - 2, -1, -1)
                if re.match(r"\s*impl\b", lines[i])
            ),
            "",
        )
        return re.search(rf"\b{re.escape(scope)}\b", impl) is not None
    return (
        re.match(
            rf"\s*(pub\s+)?(unsafe\s+)?(extern\s+\"C\"\s+)?(const\s+)?"
            rf"(fn|struct|enum|union|type|static|const|mod)\s+{re.escape(name)}\b",
            text,
        )
        is not None
    )


ITEM_DECL_RE = re.compile(
    r"\s*(pub(\([^)]*\))?\s+)?(unsafe\s+)?(extern\s+\"C\"\s+)?(const\s+)?"
    r"(fn|struct|enum|union|type|static|const|mod|trait)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
SCOPE_RE = re.compile(r"\s*(pub(\([^)]*\))?\s+)?(unsafe\s+)?(impl|trait)\b")
SEMICOLON_KINDS = frozenset({"const", "static", "type"})


def _item_end(lines, decl_idx, kind):
    """1-based end line of the item declared at 0-based decl_idx, or None.

    Brace items end at the `}` matching the first `{` at/after the
    declaration; `const`/`static`/`type` items end at the terminating
    `;`. A declaration closed by `;` before any `{` (`struct S;`,
    `fn f();`) spans its declaration line only. None means the
    terminator never arrives (malformed input). The scan is string-
    and comment-aware: `//` line comments, nestable `/* */`, `"..."`
    with escapes, `'...'` char literals (lifetimes skipped), and
    `r#*"..."*#` raw strings.
    """
    text = "\n".join(lines[decl_idx:])
    semicolon = kind in SEMICOLON_KINDS
    depth_round = depth_square = depth_brace = 0
    opened = False
    line = decl_idx + 1
    i, n = 0, len(text)
    block_depth = 0
    while i < n:
        char = text[i]
        if char == "\n":
            line += 1
            i += 1
            continue
        if block_depth > 0:
            if text.startswith("/*", i):
                block_depth += 1
                i += 2
            elif text.startswith("*/", i):
                block_depth -= 1
                i += 2
            else:
                i += 1
            continue
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text.startswith("/*", i):
            block_depth = 1
            i += 2
            continue
        if char == "r" and re.match(r"r#*\"", text[i:]):
            hashes = 0
            j = i + 1
            while text[j] == "#":
                hashes += 1
                j += 1
            closer = '"' + "#" * hashes
            end = text.find(closer, j + 1)
            if end < 0:
                return None
            line += text.count("\n", i, end + len(closer))
            i = end + len(closer)
            continue
        if char == '"':
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                    if i >= n:
                        return None
                if text[i] == "\n":
                    line += 1
                i += 1
            i += 1
            continue
        if char == "'":
            lifetime = re.match(r"'[A-Za-z_][A-Za-z0-9_]*([^'\\]|$)", text[i:])
            if lifetime is not None:
                i += 1
                continue
            i += 1
            while i < n and text[i] != "'":
                if text[i] == "\\":
                    i += 1
                    if i >= n:
                        return None
                i += 1
            i += 1
            continue
        if char == "(":
            depth_round += 1
        elif char == ")":
            depth_round -= 1
        elif char == "[":
            depth_square += 1
        elif char == "]":
            depth_square -= 1
        elif char == "{":
            depth_brace += 1
            opened = True
        elif char == "}":
            depth_brace -= 1
            if opened and depth_brace == 0 and not semicolon:
                return line
        elif char == ";":
            if semicolon and depth_round == 0 and depth_square == 0 and depth_brace == 0:
                return line
            if not semicolon and not opened and depth_brace == 0:
                return line
        i += 1
    return None


def _item_start(lines, decl_idx):
    """0-based start line: the declaration extended upward over a
    contiguous doc/attribute block (`///`, `//` but never inner `//!`,
    `/*`, `*` leaders, single-line `#[...]`). A blank line ends it.
    Multi-line attributes are not extended (fail-closed: only a cited
    doc line inside one would miss, and no row cites such a line)."""
    start = decl_idx
    while start > 0:
        prev = lines[start - 1].strip()
        if (
            prev.startswith("///")
            or (prev.startswith("//") and not prev.startswith("//!"))
            or prev.startswith("/*")
            or prev.startswith("*")
            or (prev.startswith("#") and prev.endswith("]"))
        ):
            start -= 1
        else:
            break
    return start


def _scope_matches(lines, decl_idx, scope):
    """Whether the nearest enclosing `impl`/`trait` above decl_idx names scope."""
    opener = next(
        (lines[j] for j in range(decl_idx - 1, -1, -1) if SCOPE_RE.match(lines[j])),
        "",
    )
    return re.search(rf"\b{re.escape(scope)}\b", opener) is not None


def item_spans(lines, name):
    """1-based (start, end) spans of item `name` in `lines`.

    None when the name is a deep path (more than one `::`): callers
    refuse those with a typed code. Empty means the file holds no
    such item. Spans run from the doc/attribute block through the
    closing brace or `;`; single-line declarations span one line.
    """
    if name.count("::") > 1:
        return None
    if "::" in name:
        scope, bare = name.split("::")
    else:
        scope, bare = None, name
    spans = []
    for idx, text in enumerate(lines):
        decl = ITEM_DECL_RE.match(text)
        if decl is None or decl.group(7) != bare:
            continue
        if scope is not None and not _scope_matches(lines, idx, scope):
            continue
        end = _item_end(lines, idx, decl.group(6))
        if end is None:
            continue
        spans.append((_item_start(lines, idx) + 1, end))
    return spans


def resolve_crate_dir(root, explicit, failures):
    """The lane's own crate directory: explicit `--crate-dir`, else the
    cargo-provided `$CARGO_MANIFEST_DIR`. Returns the resolved directory,
    or None after recording a failure. The directory must be absolute
    and inside root.
    """
    raw = explicit if explicit is not None else os.environ.get("CARGO_MANIFEST_DIR", "")
    if not raw:
        failures.append(("crate-dir-unresolved", "pass --crate-dir or run under cargo test"))
        return None
    candidate = Path(raw)
    if not candidate.is_absolute() or candidate.resolve() != root / CANON_DIR:
        failures.append(("crate-dir-invalid", f"crate dir must be the canonical directory inside the root: {raw}"))
        return None
    return candidate.resolve()


def live_declarations(lines, failures):
    """The crate's named root declarations and its direct impl methods."""
    declarations = {}
    impl_owner = None
    for lineno, line in enumerate(lines, start=1):
        indent = len(line) - len(line.lstrip())
        if indent == 0 and line:
            impl_owner = None
            if re.match(r"impl\b", line):
                block = re.fullmatch(r"impl (?:[\w:]+ for )?([A-Za-z_]\w*) \{", line)
                if block is None:
                    failures.append(("owner-impl", f"{OWNER_FILE}:{lineno}: unrecognized impl head"))
                else:
                    impl_owner = block[1]
        decl = ITEM_DECL_RE.match(line)
        if decl is None or decl[7] == "_":
            continue
        if indent == 0:
            name = decl[7]
        elif indent == 4 and impl_owner and decl[6] == "fn":
            name = f"{impl_owner}::{decl[7]}"
        else:
            continue
        if name in declarations:
            failures.append(("owner-duplicate", f"{OWNER_FILE}:{lineno}: duplicate {name}"))
        declarations[name] = lineno
    return declarations


def check_wiring(root, crate_dir, failures):
    """Refuse a second producer, an alias, or a resurrected mirror."""
    if os.path.lexists(root / "crates/bpf-multi"):
        failures.append(("legacy-tree", "retired crate path is present"))
    if os.path.lexists(crate_dir / "MIRRORS.toml"):
        failures.append(("legacy-mirror", "retired mirror metadata is present"))
    try:
        manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
        lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        return [("cargo-input", f"cannot read locked workspace metadata: {error}")]
    normal = manifest.get("dependencies", {}).get(PACKAGE)
    members = manifest.get("workspace", {}).get("members", [])
    lock_packages = lock.get("package", [])
    owners = [p for p in lock_packages if p.get("name") == PACKAGE]
    app = [p for p in lock_packages if p.get("name") == "p11scope"]
    aliases = any(
        name != PACKAGE and isinstance(row, dict)
        and (row.get("package") == PACKAGE or row.get("path") == CANON_DIR)
        for name, row in manifest.get("dependencies", {}).items()
    )
    if (
        not isinstance(normal, dict) or normal.get("path") != CANON_DIR
        or "package" in normal or members.count(CANON_DIR) != 1
        or aliases or len(owners) != 1 or len(app) != 1
        or app[0].get("dependencies", []).count(PACKAGE) != 1
    ):
        failures.append(("owner-edge", "expected one direct non-aliased locked normal owner"))
    return []


def check(root, crate_arg):
    """Return refusals and counts for the live caller and owner inventories."""
    failures = []
    crate_dir = resolve_crate_dir(root, crate_arg, failures)
    if crate_dir is None:
        return failures, 0, 0, 0, 0
    crate_rel = crate_dir.relative_to(root).as_posix() + "/"
    callers_path = crate_dir / "CALLERS.md"
    try:
        callers_text = callers_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return [("no-callers", f"cannot read {callers_path}: {error}")], 0, 0, 0, 0
    try:
        source = root / OWNER_FILE
        if source.is_symlink() or source.parent.is_symlink():
            raise OSError("owner file or source directory is a symlink")
        owner_bytes = source.read_bytes()
        owner_lines = owner_bytes.decode("utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        return [("owner-unreadable", f"cannot read {OWNER_FILE}: {error}")], 0, 0, 0, 0
    if LEGACY.search(owner_bytes):
        failures.append(("legacy-reference", f"{OWNER_FILE}: retired import in owner"))
    failures.extend(check_wiring(root, crate_dir, failures))
    expected_owned = live_declarations(owner_lines, failures)
    owned = {}
    cited = {}
    symbols = {}
    seen_markers = set()
    for lineno, raw in enumerate(callers_text.splitlines(), start=1):
        line = raw.strip()
        if not line.startswith("|"):
            continue
        cells = split_row(line)
        disposition = next((cell for cell in cells if cell in DISPOSITIONS), None)
        markers = MARKER_RE.findall(cells[0]) if cells else []
        if disposition is None:
            if markers:
                failures.append(
                    ("site-no-disposition", f"line {lineno}: site with no disposition")
                )
            continue
        if disposition == "OWNED":
            if len(cells) != 3:
                failures.append(("owned-cells", f"line {lineno}: OWNED rows have 3 cells"))
                continue
            if len(markers) != 1:
                failures.append(("owned-site", f"line {lineno}: OWNED rows cite one site"))
                continue
            names = []
            for span in TICKED_RE.findall(MARKER_RE.sub("", cells[0])):
                names.extend(part.strip() for part in span.split(","))
            names = [name for name in names if name]
            if len(names) != 1 or not PATH_RE.match(names[0]):
                failures.append(("owned-name", f"line {lineno}: OWNED rows name one item"))
                continue
            new = cells[1].strip()
            if new != f"`scopekit_uprobe_multi::{names[0]}`":
                failures.append(
                    ("owned-new", f"line {lineno}: new item must name {names[0]}")
                )
                continue
            if markers[0][0] != OWNER_FILE:
                failures.append(("owned-path", f"line {lineno}: declaration must be in {OWNER_FILE}"))
                continue
            key = names[0]
            if key in owned:
                failures.append(("owned-dup", f"line {lineno}: duplicate OWNED row"))
                continue
            owned[key] = int(markers[0][1])
            continue
        if len(cells) != 5:
            failures.append(("caller-cells", f"line {lineno}: caller rows have 5 cells"))
            continue
        if len(markers) != 1:
            failures.append(("caller-site", f"line {lineno}: caller rows cite one site"))
            continue
        site = (markers[0][0], int(markers[0][1]))
        if site in seen_markers:
            failures.append(("caller-site-dup", f"line {lineno}: duplicate site marker"))
            continue
        seen_markers.add(site)
        if not is_clean_relative(site[0]):
            failures.append(("caller-path", f"line {lineno}: marker path is not clean"))
            continue
        symbol = cells[1].strip()
        if not (
            symbol.startswith("`")
            and symbol.endswith("`")
            and SYMBOL_RE.match(symbol[1:-1])
        ):
            failures.append(("caller-symbol", f"line {lineno}: bad symbol cell"))
            continue
        kind = cells[2].strip()
        if not (kind.startswith("`") and kind.endswith("`") and kind[1:-1] in KINDS):
            failures.append(("caller-kind", f"line {lineno}: bad kind cell"))
            continue
        kind = kind[1:-1]
        if KIND_DISPOSITION[kind] != disposition:
            failures.append(
                ("caller-kind-disposition", f"line {lineno}: kind {kind} takes another disposition")
            )
            continue
        if not cells[4].strip():
            failures.append(("caller-notes", f"line {lineno}: notes cell is empty"))
            continue
        cited[site] = kind
        symbols[site] = symbol[1:-1]

    if not expected_owned or set(owned) != set(expected_owned):
        failures.append(("owned-set", f"missing {sorted(expected_owned.keys() - owned.keys())}; "
                         f"extra {sorted(owned.keys() - expected_owned.keys())}"))
    for name in sorted(owned.keys() & expected_owned.keys()):
        if owned[name] != expected_owned[name] or not declares(owner_lines, owned[name], name):
            failures.append(("marker-decl", f"OWNED {name}: line {owned[name]} declares no such item"))

    # Caller set equals the hit universe, both ways.
    universe = {}
    for rel, lineno, text in iter_files(root, crate_rel, failures):
        universe[(rel, lineno)] = text
    for site in sorted(set(universe) - set(cited)):
        failures.append(("hit-unrowed", f"hit {site[0]}:{site[1]} has no caller row"))
    for site in sorted(set(cited) - set(universe)):
        failures.append(("row-unmatched", f"caller row {site[0]}:{site[1]} matches no hit"))
    for site, kind in sorted(cited.items()):
        if site not in universe:
            continue
        if kind_of(site[0], universe[site]) != kind:
            failures.append(("kind-mismatch", f"caller row {site[0]}:{site[1]}: wrong kind"))
    if not universe:
        failures.append(("universe-empty", "hit universe is empty"))

    # Caller rows name their enclosing item: a `.rs` row with a real
    # symbol requires the named file to hold that item with the cited
    # line inside its span (doc/attribute block through the closing
    # brace or `;`). `<top>` rows and non-Rust sites keep kind-from-path
    # as their guard. Rows outside the universe already failed above.
    file_cache = {}
    for site in sorted(cited):
        if site not in universe:
            continue
        path, lineno = site
        if not path.endswith(".rs"):
            continue
        symbol = symbols[site]
        if symbol == "<top>":
            continue
        if symbol.count("::") > 1:
            failures.append(
                ("symbol-deep-item", f"caller row {path}:{lineno}: nested symbol is not resolved")
            )
            continue
        if path not in file_cache:
            try:
                file_cache[path] = (root / path).read_text(encoding="utf-8").splitlines()
            except OSError:
                # Unreachable short of TOCTOU (the walk just read it);
                # route into the absent diagnosis below, no silent pass.
                file_cache[path] = []
        spans = item_spans(file_cache[path], symbol)
        if not spans:
            failures.append(
                ("symbol-absent", f"caller row {path}:{lineno}: {path} holds no `{symbol}`")
            )
        elif not any(start <= lineno <= end for start, end in spans):
            failures.append(
                ("symbol-outside-span", f"caller row {path}:{lineno}: line outside `{symbol}`")
            )

    return sorted(set(failures)), len(universe), len(cited), len(owned), len(expected_owned)


def main(argv):
    args = list(argv[1:])
    emit = "--emit-records" in args
    args = [arg for arg in args if arg != "--emit-records"]
    crate_arg = None
    if "--crate-dir" in args:
        at = args.index("--crate-dir")
        if at + 1 >= len(args):
            print("usage: check-callers.py [--emit-records] ROOT [--crate-dir DIR]")
            return 2
        crate_arg = args[at + 1]
        del args[at : at + 2]
    if len(args) > 1:
        print("usage: check-callers.py [--emit-records] ROOT [--crate-dir DIR]")
        return 2
    root = Path(args[0]).resolve() if args else None
    if root is None:
        root = Path(__file__).resolve().parent.parent.parent.parent.parent
    if emit:
        emit_failures = []
        crate_dir = resolve_crate_dir(root, crate_arg, emit_failures)
        if crate_dir is None:
            print(f"check-callers.py: {emit_failures[0][1]}", file=sys.stderr)
            return 1
        crate_rel = crate_dir.relative_to(root).as_posix() + "/"
        scan_failures = []
        records = list(iter_files(root, crate_rel, scan_failures))
        if scan_failures:
            for code, detail in sorted(set(scan_failures)):
                print(f"{MACHINE_PREFIX}refusal: {code} {sanitize(detail)}")
            return 1
        for rel, lineno, _ in records:
            print(f"{rel}\t{lineno}")
        return 0
    failures, n_universe, n_cited, n_owned, n_expected = check(root, crate_arg)
    if failures:
        print("FAIL: inventory open")
        for _, detail in failures:
            print(f"  - {detail}")
    else:
        print("OK: inventory closed")
        print(f"equality: {n_universe} hit records, {n_cited} cited tuples")
        print(f"owned: {n_owned} items")
    print(f"{MACHINE_PREFIX}verdict: {'fail' if failures else 'ok'}")
    print(f"{MACHINE_PREFIX}universe: {n_universe}")
    print(f"{MACHINE_PREFIX}cited: {n_cited}")
    print(f"{MACHINE_PREFIX}owned: {n_owned}")
    print(f"{MACHINE_PREFIX}expected_owned: {n_expected}")
    for code, detail in failures:
        print(f"{MACHINE_PREFIX}failure: {code} {sanitize(detail)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
