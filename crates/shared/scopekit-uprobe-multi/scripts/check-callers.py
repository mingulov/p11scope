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
2. Ported rows (section 1): each names exactly one sibling `MIRRORS.toml`
   item, each mirror row has exactly one PORTED row, and each PORTED
   marker sits on its item's declaration line in the old file. Every
   mirrored row is a copy row against the verbatim `src/lib.rs`; until
   the extractor-backed mirror check integrates, this script enforces
   the content half as whole-file byte identity between the old file
   and the copy (strictly stronger than the extractor's token compare:
   even a comment-only drift fails until the copy follows).

Inventory files resolve under ROOT/`crates/shared/scopekit-uprobe-multi/`,
so fixture trees can drive every check. Every failure carries a stable
machine code; tests decide on the `@@@` machine block, never on prose.

Usage: `python3 -I scripts/check-callers.py [ROOT]`. `--emit-records`
prints the hit universe as TSV and exits 0. Deterministic output
(stable sorts).
"""

import re
import sys
import tomllib
from pathlib import Path

LANE_DIR = "crates/shared/scopekit-uprobe-multi"
OLD_FILE = "crates/bpf-multi/src/lib.rs"
COPY_FILE = "src/lib.rs"
PATTERN = re.compile(rb"bpf[-_]multi")
MARKER_RE = re.compile(r"`([^`]*):(\d+)`")
TICKED_RE = re.compile(r"`([^`]*)`")
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*$")
PATH_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")
SYMBOL_RE = re.compile(r"<top>|[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")
MACHINE_PREFIX = "@@@"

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


def has_control_chars(text):
    return any(ord(char) < 32 and char not in ("\t",) for char in text)


def sanitize(detail):
    return detail.replace("\n", "?").replace("\r", "?").replace("\t", "?")


def iter_files(root, failures):
    """Every hit line as (relpath, lineno, text), failing closed."""
    hits = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            failures.append(("symlink-found", f"not followed: {rel}"))
            continue
        if not path.is_file():
            continue
        if has_control_chars(rel):
            failures.append(("bad-path", f"control characters: {sanitize(rel)}"))
            continue
        if any(part in SKIP_SEGMENTS for part in rel.split("/")):
            continue
        if rel.startswith(SKIP_PREFIXES):
            continue
        try:
            raw = path.read_bytes()
        except OSError as error:
            failures.append(("unreadable-file", f"{rel}: {error}"))
            continue
        for lineno, line in enumerate(raw.split(b"\n"), start=1):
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
    if path == SCRIPT_PATH:
        return "script"
    if path in PROSE_PATHS:
        return "prose"
    if re.match(r"\s*(pub\s+)?use\s+p11scope_bpf_multi\b", text):
        return "use"
    stripped = text.strip()
    if path.endswith(".rs") and (
        stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    ):
        return "comment"
    if "p11scope_bpf_multi::" in text:
        return "path"
    return None


def declares(lines, lineno, name):
    """Whether the 1-based line declares the item (top-level or method)."""
    if lineno < 1 or lineno > len(lines):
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


def resolves(lines, name):
    """Whether the item is declared anywhere in the lines."""
    return any(declares(lines, lineno, name) for lineno in range(1, len(lines) + 1))


def check(root):
    """Run every check; return (failures, universe, cited, ported, rows).

    `failures` is a list of (code, detail) with stable machine codes.
    """
    failures = []
    crate_dir = root / LANE_DIR
    callers_path = crate_dir / "CALLERS.md"
    mirrors_path = crate_dir / "MIRRORS.toml"

    try:
        callers_text = callers_path.read_text(encoding="utf-8")
    except OSError as error:
        return [("no-callers", f"cannot read {callers_path}: {error}")], 0, 0, 0, 0
    try:
        mirrors_doc = tomllib.loads(mirrors_path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        return [("no-mirrors", f"cannot parse {mirrors_path}: {error}")], 0, 0, 0, 0

    # MIRRORS.toml shape: schema/crate/list, then one combined verdict
    # per row (copy rows against the verbatim copy, mirrored or switched).
    top_problems = []
    if mirrors_doc.get("schema") != 1:
        top_problems.append("schema must be 1")
    if mirrors_doc.get("crate") != Path(LANE_DIR).name:
        top_problems.append(f"crate must be {Path(LANE_DIR).name!r}")
    rows = mirrors_doc.get("mirrors")
    if not isinstance(rows, list):
        top_problems.append("mirrors must be a list of rows")
        rows = []
    if top_problems:
        failures.append(("mirrors-top", "; ".join(top_problems)))
    mirror_items = {}
    for index, row in enumerate(rows):
        where = f"row {index}"
        problems = []
        if not isinstance(row, dict):
            problems.append("must be a table")
        elif (keys := set(row)) == {"old_file", "item", "live", "state"}:
            # Live rows exist only as the switched close of this lane's
            # copy rows (the copy is the surviving product, so it cannot
            # be deleted at the switch); a live mirrored row is rejected.
            if row["old_file"] != OLD_FILE:
                problems.append(f"old_file must be {OLD_FILE}")
            if not isinstance(row["item"], str) or not PATH_RE.match(row["item"]):
                problems.append("item must be an item path")
            if row["live"] is not True:
                problems.append("live must be true")
            if row["state"] != "switched":
                problems.append("live rows must be switched")
        elif keys == {"old_file", "item", "copy_file", "copy_item", "state"}:
            if row["old_file"] != OLD_FILE:
                problems.append(f"old_file must be {OLD_FILE}")
            if not isinstance(row["item"], str) or not PATH_RE.match(row["item"]):
                problems.append("item must be an item path")
            copy_file = row["copy_file"]
            if (
                not isinstance(copy_file, str)
                or not copy_file.endswith(".rs")
                or not is_clean_relative(copy_file)
            ):
                problems.append("copy_file must be a clean relative .rs path")
            if not isinstance(row["copy_item"], str) or not PATH_RE.match(row["copy_item"]):
                problems.append("copy_item must be an item path")
            if row["state"] not in ("mirrored", "switched"):
                problems.append("state must be mirrored|switched")
        else:
            problems.append("keys must be old_file/item/copy_file/copy_item/state or old_file/item/live/state")
        if problems:
            failures.append(("row-shape", f"{where}: {'; '.join(problems)}"))
            continue
        key = (row["old_file"], row["item"])
        if key in mirror_items:
            failures.append(("row-dup", f"{where} repeats {key}"))
            continue
        mirror_items[key] = row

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
                failures.append(
                    ("site-no-disposition", f"line {lineno}: site with no disposition")
                )
            continue
        if disposition == "PORTED":
            if len(cells) != 3:
                failures.append(("ported-cells", f"line {lineno}: PORTED rows have 3 cells"))
                continue
            if len(markers) != 1:
                failures.append(("ported-site", f"line {lineno}: PORTED rows cite one site"))
                continue
            names = []
            for span in TICKED_RE.findall(MARKER_RE.sub("", cells[0])):
                names.extend(part.strip() for part in span.split(","))
            names = [name for name in names if name]
            if len(names) != 1 or not PATH_RE.match(names[0]):
                failures.append(("ported-name", f"line {lineno}: PORTED rows name one item"))
                continue
            new = cells[1].strip()
            if new != f"`scopekit_uprobe_multi::{names[0]}`":
                failures.append(
                    ("ported-new", f"line {lineno}: new item must name {names[0]}")
                )
                continue
            key = (markers[0][0], names[0])
            if key in ported:
                failures.append(("ported-dup", f"line {lineno}: duplicate PORTED row"))
                continue
            ported[key] = int(markers[0][1])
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

    # Ported set equals the mirror set, both ways.
    ported_names = {(old_file, name) for (old_file, name) in ported}
    for key in sorted(set(mirror_items) - ported_names):
        failures.append(("mirror-unrowed", f"mirror item {key[1]} has no PORTED row"))
    for key in sorted(ported_names - set(mirror_items)):
        failures.append(("ported-unmirrored", f"PORTED {key[1]} has no mirror row"))

    # PORTED markers sit on their items' declaration lines. Old-file
    # readability is enforced by the walk's unreadable-file check (the
    # old file is never skipped); when unreadable the walk already
    # failed and marker verification is skipped.
    try:
        old_lines = (root / OLD_FILE).read_text(encoding="utf-8").splitlines()
    except OSError:
        old_lines = None
    if old_lines is None:
        failures.append(("old-missing", f"cannot read old file {OLD_FILE}"))
    else:
        for (old_file, name), lineno in sorted(ported.items()):
            if old_file != OLD_FILE:
                continue
            if lineno < 1 or lineno > len(old_lines):
                failures.append(("marker-range", f"PORTED {name}: line {lineno} outside {old_file}"))
                continue
            if not declares(old_lines, lineno, name):
                # Distinguish a wrong impl scope from a wrong line.
                scoped = (
                    "::" in name
                    and re.match(rf"\s*(pub\s+)?fn\s+{re.escape(name.split('::')[1])}\b", old_lines[lineno - 1])
                    is not None
                )
                code = "marker-scope" if scoped else "marker-decl"
                failures.append((code, f"PORTED {name}: line {lineno} declares no such item"))
                continue

    # Caller set equals the hit universe, both ways.
    universe = {}
    for rel, lineno, text in iter_files(root, failures):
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
    for (old_file, _), lineno in ported.items():
        if (old_file, lineno) in universe:
            failures.append(("ported-is-hit", f"PORTED marker {old_file}:{lineno} is a hit line"))
    if not universe:
        failures.append(("universe-empty", "hit universe is empty"))

    # Mirror content: every mirrored row names the verbatim copy, whose
    # bytes must equal the old file's (interim whole-file gate until the
    # extractor compares per-item tokens). A switched row must have lost
    # its copy, so a row cannot be flipped to dodge a red mirror.
    for (old_file, name), row in sorted(mirror_items.items()):
        if "copy_file" in row and row["copy_file"] != COPY_FILE:
            failures.append(
                ("copy-unexpected", f"row {name}: copy_file must be {COPY_FILE}")
            )
    if old_lines is not None:
        try:
            new_bytes = (crate_dir / COPY_FILE).read_bytes()
            old_bytes = (root / OLD_FILE).read_bytes()
        except OSError as error:
            failures.append(("verbatim-unreadable", f"cannot read a compared file: {error}"))
        else:
            if new_bytes != old_bytes:
                old_split = old_bytes.split(b"\n")
                new_split = new_bytes.split(b"\n")
                first = next(
                    (
                        index + 1
                        for index, (left, right) in enumerate(zip(old_split, new_split))
                        if left != right
                    ),
                    min(len(old_split), len(new_split)) + 1,
                )
                failures.append(
                    ("verbatim-drift", f"copy differs from {OLD_FILE} at line {first}")
                )
    for (old_file, name), row in sorted(mirror_items.items()):
        if row["state"] != "switched" or "copy_file" not in row:
            continue
        try:
            copy_lines = (crate_dir / row["copy_file"]).read_text(encoding="utf-8").splitlines()
        except OSError:
            # Gone counts as closed; readability of the surviving copy
            # is enforced by verbatim-unreadable, so no hole here.
            continue
        if resolves(copy_lines, row["copy_item"]):
            failures.append(
                ("switched-copy-present", f"switched row {name} still has its copy")
            )

    # Deduplicate identical failures; counts for the machine block.
    unique = sorted(set(failures))
    return unique, len(universe), len(cited), len(ported), len(mirror_items)


def main(argv):
    root = Path(argv[1]).resolve() if len(argv) > 1 and argv[1] != "--emit-records" else None
    if root is None:
        root = Path(__file__).resolve().parent.parent.parent.parent.parent
    if "--emit-records" in argv:
        for rel, lineno, _ in iter_files(root, []):
            print(f"{rel}\t{lineno}")
        return 0
    failures, n_universe, n_cited, n_ported, n_rows = check(root)
    if failures:
        print("FAIL: inventory open")
        for _, detail in failures:
            print(f"  - {detail}")
    else:
        print("OK: inventory closed")
        print(f"equality: {n_universe} hit records, {n_cited} cited tuples")
        print(f"ported: {n_ported} items")
    print(f"{MACHINE_PREFIX}verdict: {'fail' if failures else 'ok'}")
    print(f"{MACHINE_PREFIX}universe: {n_universe}")
    print(f"{MACHINE_PREFIX}cited: {n_cited}")
    print(f"{MACHINE_PREFIX}ported: {n_ported}")
    print(f"{MACHINE_PREFIX}mirror_rows: {n_rows}")
    for code, detail in failures:
        print(f"{MACHINE_PREFIX}failure: {code} {sanitize(detail)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
