#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CALLERS.md closure check for scopekit-uprobe-multi.

The port is a verbatim copy of `crates/bpf-multi`, so the inventory has
two strict halves:

1. Caller rows (section 2): every worktree line outside `crates/shared`
   that names the old crate (`bpf[-_]multi`) is cited by exactly one
   row, and every row cites a real matching line. Set equality on
   `(path, line)`, nonzero. The kind follows from the hit line and the
   disposition follows from the kind, so a misclassified row fails.
2. Ported rows (section 1): each names exactly one sibling MIRRORS.toml
   item, each mirror row has exactly one PORTED row, and each PORTED
   marker sits on its item's declaration line in the old file.

Usage: `python3 -I scripts/check-callers.py [ROOT]` (default ROOT is the
worktree that holds this script). `--emit-records` prints the hit
universe as TSV and exits 0. Deterministic output (stable sorts).
"""

import re
import sys
import tomllib
from pathlib import Path

CRATE_DIR_NAME = "scopekit-uprobe-multi"
NEW_CRATE_PATH = "scopekit_uprobe_multi"
OLD_FILE = "crates/bpf-multi/src/lib.rs"
PATTERN = re.compile(rb"bpf[-_]multi")
MARKER_RE = re.compile(r"`([^`]*):(\d+)`")
TICKED_RE = re.compile(r"`([^`]*)`")
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*$")
PATH_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")
SYMBOL_RE = re.compile(r"<top>|[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")

DISPOSITIONS = ("PORTED", "SERVED", "LIST", "SCRIPT", "PROSE")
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
})
PROSE_PATHS = frozenset({
    "scripts/measure-verifier-headroom.py",
    "third-party/README.md",
})
SCRIPT_PATH = "scripts/qualify-release-matrix.sh"

SKIP_SEGMENTS = frozenset({".git", "target"})
SKIP_PREFIXES = ("crates/shared/", "third-party/src/")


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


def iter_files(root):
    hits = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if any(part in SKIP_SEGMENTS for part in rel.split("/")):
            continue
        if rel.startswith(SKIP_PREFIXES):
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        for lineno, line in enumerate(raw.split(b"\n"), start=1):
            if PATTERN.search(line):
                hits.append((rel, lineno, line.decode("utf-8", errors="replace")))
    return hits


def kind_of(path, text):
    """The kind a hit line takes, or None when it takes none."""
    stripped = text.strip()
    if path.endswith("Cargo.toml"):
        return "manifest"
    if path == "Cargo.lock":
        return "lock"
    if path in LIST_PATHS:
        return "list"
    if path == SCRIPT_PATH:
        return "script"
    if path in PROSE_PATHS:
        return "prose"
    if re.match(r"\s*use\s+p11scope_bpf_multi\b", text):
        return "use"
    if path.endswith(".rs") and stripped.startswith("//"):
        return "comment"
    if "p11scope_bpf_multi::" in text:
        return "path"
    return None


def check(root):
    failures = []
    crate_dir = Path(__file__).resolve().parent.parent
    callers_path = crate_dir / "CALLERS.md"
    mirrors_path = crate_dir / "MIRRORS.toml"

    try:
        callers_text = callers_path.read_text(encoding="utf-8")
    except OSError as error:
        return [f"cannot read CALLERS.md: {error}"], 0, 0, 0
    try:
        mirrors_doc = tomllib.loads(mirrors_path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        return [f"cannot parse MIRRORS.toml: {error}"], 0, 0, 0

    # MIRRORS.toml shape (this lane: one old file, live rows, mirrored).
    if mirrors_doc.get("schema") != 1:
        failures.append("MIRRORS.toml: schema must be 1")
    if mirrors_doc.get("crate") != CRATE_DIR_NAME:
        failures.append(f"MIRRORS.toml: crate must be {CRATE_DIR_NAME!r}")
    rows = mirrors_doc.get("mirrors")
    mirror_items = {}
    if not isinstance(rows, list):
        failures.append("MIRRORS.toml: mirrors must be a list of rows")
        rows = []
    for index, row in enumerate(rows):
        where = f"MIRRORS.toml row {index}"
        if not isinstance(row, dict):
            failures.append(f"{where}: must be a table")
            continue
        if set(row) != {"old_file", "item", "live", "state"}:
            failures.append(f"{where}: keys must be old_file/item/live/state")
            continue
        if row["old_file"] != OLD_FILE:
            failures.append(f"{where}: old_file must be {OLD_FILE}")
        if not isinstance(row["item"], str) or not PATH_RE.match(row["item"]):
            failures.append(f"{where}: item must be an item path")
        if row["live"] is not True:
            failures.append(f"{where}: live must be true")
        if row["state"] != "mirrored":
            failures.append(f"{where}: state must be mirrored")
        if row["item"] in mirror_items:
            failures.append(f"{where}: duplicate item {row['item']!r}")
        mirror_items[row["item"]] = row["old_file"]

    # CALLERS.md rows.
    ported = {}
    cited = {}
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
                failures.append(f"CALLERS.md:{lineno}: row cites a site with no disposition")
            continue
        if disposition == "PORTED":
            if len(cells) != 3:
                failures.append(f"CALLERS.md:{lineno}: PORTED rows have exactly 3 cells")
                continue
            if len(markers) != 1:
                failures.append(f"CALLERS.md:{lineno}: PORTED rows cite exactly one site")
                continue
            names = []
            for span in TICKED_RE.findall(MARKER_RE.sub("", cells[0])):
                names.extend(part.strip() for part in span.split(","))
            names = [name for name in names if name]
            if len(names) != 1 or not PATH_RE.match(names[0]):
                failures.append(f"CALLERS.md:{lineno}: PORTED rows name exactly one item")
                continue
            new = cells[1].strip()
            if new != f"`{NEW_CRATE_PATH}::{names[0]}`":
                failures.append(
                    f"CALLERS.md:{lineno}: new item must be "
                    f"`{NEW_CRATE_PATH}::{names[0]}`"
                )
                continue
            key = (markers[0][0], names[0])
            if key in ported:
                failures.append(f"CALLERS.md:{lineno}: duplicate PORTED row for {key}")
                continue
            ported[key] = int(markers[0][1])
            continue
        if len(cells) != 5:
            failures.append(f"CALLERS.md:{lineno}: caller rows have exactly 5 cells")
            continue
        if len(markers) != 1:
            failures.append(f"CALLERS.md:{lineno}: caller rows cite exactly one site")
            continue
        site = (markers[0][0], int(markers[0][1]))
        if site in seen_markers:
            failures.append(f"CALLERS.md:{lineno}: duplicate site marker {site[0]}:{site[1]}")
            continue
        seen_markers.add(site)
        if not is_clean_relative(site[0]):
            failures.append(f"CALLERS.md:{lineno}: marker path is not clean: {site[0]}")
            continue
        symbol = cells[1].strip()
        if not (symbol.startswith("`") and symbol.endswith("`")
                and SYMBOL_RE.match(symbol[1:-1])):
            failures.append(f"CALLERS.md:{lineno}: bad symbol cell {symbol!r}")
            continue
        kind = cells[2].strip()
        if not (kind.startswith("`") and kind.endswith("`")
                and kind[1:-1] in KINDS):
            failures.append(f"CALLERS.md:{lineno}: bad kind cell {kind!r}")
            continue
        kind = kind[1:-1]
        if KIND_DISPOSITION[kind] != disposition:
            failures.append(
                f"CALLERS.md:{lineno}: kind {kind} takes disposition "
                f"{KIND_DISPOSITION[kind]}, not {disposition}"
            )
            continue
        if not cells[4].strip():
            failures.append(f"CALLERS.md:{lineno}: notes cell is empty")
            continue
        cited[site] = kind

    # Ported set equals the mirror set, both ways; markers declare items.
    ported_names = {name for (_, name) in ported}
    for name in sorted(set(mirror_items) - ported_names):
        failures.append(f"mirror item {name} has no PORTED row")
    for old_file, name in sorted(set(ported) - {(OLD_FILE, n) for n in mirror_items}):
        failures.append(f"PORTED row {old_file}:{name} has no mirror row")
    try:
        old_lines = (root / OLD_FILE).read_text(encoding="utf-8").splitlines()
    except OSError:
        old_lines = []
        failures.append(f"cannot read old file {OLD_FILE}")
    for (old_file, name), lineno in sorted(ported.items()):
        if old_file != OLD_FILE or not old_lines:
            continue
        if lineno < 1 or lineno > len(old_lines):
            failures.append(f"PORTED {name}: line {lineno} is outside {old_file}")
            continue
        text = old_lines[lineno - 1]
        if "::" in name:
            scope, bare = name.split("::")
            if not re.match(rf"\s*(pub\s+)?fn\s+{re.escape(bare)}\b", text):
                failures.append(f"PORTED {name}: line {lineno} declares no fn {bare}")
                continue
            impl = next((
                old_lines[i] for i in range(lineno - 2, -1, -1)
                if re.match(r"\s*impl\b", old_lines[i])
            ), "")
            if not re.search(rf"\b{re.escape(scope)}\b", impl):
                failures.append(f"PORTED {name}: no enclosing impl {scope} above line {lineno}")
        elif not re.match(
            rf"\s*(pub\s+)?(unsafe\s+)?(extern\s+\"C\"\s+)?(const\s+)?"
            rf"(fn|struct|enum|union|type|static|const|mod)\s+{re.escape(name)}\b", text
        ):
            failures.append(f"PORTED {name}: line {lineno} declares no item {name}")

    # Caller set equals the hit universe, both ways.
    universe = {}
    for rel, lineno, text in iter_files(root):
        universe[(rel, lineno)] = text
    for site in sorted(set(universe) - set(cited)):
        failures.append(f"hit {site[0]}:{site[1]} has no caller row")
    for site in sorted(set(cited) - set(universe)):
        failures.append(f"caller row {site[0]}:{site[1]} matches no hit")
    for site, kind in sorted(cited.items()):
        if site not in universe:
            continue
        if kind_of(site[0], universe[site]) != kind:
            failures.append(
                f"caller row {site[0]}:{site[1]}: kind {kind} does not fit the hit line"
            )
    for (old_file, _), lineno in ported.items():
        if (old_file, lineno) in universe:
            failures.append(f"PORTED marker {old_file}:{lineno} is also a hit line")
    if not universe:
        failures.append("hit universe is empty")
    if not cited:
        failures.append("no caller rows cited")

    if failures:
        return sorted(set(failures)), len(universe), len(cited), len(ported)
    return [], len(universe), len(cited), len(ported)


def main(argv):
    root = Path(argv[1]).resolve() if len(argv) > 1 and argv[1] != "--emit-records" else None
    if root is None:
        root = Path(__file__).resolve().parent.parent.parent.parent.parent
    if "--emit-records" in argv:
        for rel, lineno, _ in iter_files(root):
            print(f"{rel}\t{lineno}")
        return 0
    failures, n_universe, n_cited, n_ported = check(root)
    if failures:
        print("FAIL: inventory open")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("OK: inventory closed")
    print(f"equality: {n_universe} hit records, {n_cited} cited tuples")
    print(f"ported: {n_ported} items")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
