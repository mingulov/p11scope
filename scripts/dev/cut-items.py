#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Cut whole top-level items out of a Rust file into child modules.

A lane writes a recipe (line spans to child names, from `items` below)
and this script performs the mechanical cut: new child files with the
recipe header and facade line, span removal from the root, and insertion
of the `mod` and re-export lines at anchored positions.

This script is an untrusted convenience (plan r1 section 4): it gates
nothing. Each commit is proven independently by the moved-line residual
check (plan r1 5.3) until movecheck lands, plus `cargo fmt --check`,
the frozen-paths check and `cargo check --all-targets`.

All syntax decisions (item spans, member spans, R7 visibility edits)
come from the syn-based `cutscan` helper in
`crates/devtools/cutscan`; this script only assembles text. Build it
once per checkout (offline, pinned deps, own lockfile):

  cargo build --locked --offline \
      --manifest-path crates/devtools/cutscan/Cargo.toml

Usage:
  scripts/dev/cut-items.py items <file.rs>
  scripts/dev/cut-items.py members <file.rs> <start> <end>
  scripts/dev/cut-items.py cut <recipe.toml> [--dry-run]

Recipe (TOML, schema "p11scope-cut-items/1"):
  root = "src/discovery/caller_registry.rs"
  [decl]                      # mod lines; form is plain (default) or path
  form = "plain"
  after = "pub(crate) mod metadata;"   # or "<EOF>" to append at the end
                              # (tests-out: the decl must follow all
                              # production code, never precede it)
  [facade]                    # re-export lines plus R6/R8 extras
  after = "use std::time::{Duration, Instant};"
  extra = ["use super::{x};"]
  [[child]]
  name = "gaps"               # file defaults to <dir>/<stem>/<name>.rs
  vis = "pub(crate)"          # re-export visibility in the root
  spans = [[7360, 7470]]      # 1-based inclusive line spans, whole items
  header = ["impl CallerRegistry {"]  # optional wrap for impl pieces (R9)
  footer = ["}"]
  vis_up = true               # blanket R7: private -> pub(super),
                              # pub(super) -> pub_super_to below
  pub_super_to = "pub(in crate::discovery::caller_registry)"
  use_super = false           # skip the auto `use super::*;` (C1: moved)
  no_facade = true            # skip the root re-export (test modules)
  no_decl = true              # skip the `mod` line (child already declared)
  append = true               # dest must exist (or be created by an
                              # earlier piece of the same recipe);
                              # spans are appended to it (no
                              # SPDX/split-from/use-super header is
                              # added; header/footer/replace/vis_up still
                              # apply to the appended body)
  facade_root = "src/discovery/engine.rs"  # optional: decl and facade
                              # lines go into this file instead of root
                              # (anchors resolve there); the cut still
                              # reads spans and SPDX from root
  modvis = "pub(crate)"       # visibility of the `mod` line itself
  attrs = ["#[cfg(test)]"]    # attributes above the `mod` line
  unwrap = "mod tests {"      # replace this kept line by the mod line
                              # (attrs must be empty: kept attrs stay above)
  strip_last = 1              # drop N trailing span lines in the child
  replace = [["    fn f(", "    pub(super) fn f("]]  # R7, exactly once each
"""

import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

SCHEMA = "p11scope-cut-items/1"
SPLIT_ATTR = "//! split-from: "


def cutscan_bin():
    """Locate the cutscan helper, refusing stale or missing binaries."""
    override = os.environ.get("CUTSCAN")
    if override:
        found = Path(override)
    else:
        repo = Path(__file__).resolve().parent.parent.parent
        found = (
            repo / "crates" / "devtools" / "cutscan" / "target" / "debug" / "cutscan"
        )
        crate = repo / "crates" / "devtools" / "cutscan"
        sources = [
            crate / "Cargo.toml",
            crate / "Cargo.lock",
            crate / "src" / "main.rs",
            crate / "src" / "lib.rs",
            crate / "src" / "mods.rs",
        ]
        if found.exists() and all(path.exists() for path in sources):
            newest = max(path.stat().st_mtime for path in sources)
            if found.stat().st_mtime < newest:
                raise SystemExit(
                    "cutscan binary is older than its sources: rebuild with\n"
                    "  cargo build --locked --offline "
                    "--manifest-path crates/devtools/cutscan/Cargo.toml"
                )
    if not (found.exists() and os.access(found, os.X_OK)):
        raise SystemExit(
            f"cutscan binary missing at {found}: build it once with\n"
            f"  cargo build --locked --offline "
            f"--manifest-path crates/devtools/cutscan/Cargo.toml"
        )
    return found


# Success-record schema per cutscan subcommand: exact top-level keys
# plus value shapes. A well-formed JSON object with the wrong schema
# (e.g. `{}`) is refused, not trusted.
SCHEMAS = {
    "items": ({"items"}, list),
    "members": ({"members"}, list),
    "widen": ({"edits"}, list),
    "check": ({"ok"}, None),
    "mods": ({"mods"}, list),
    "depcheck": ({"ok", "files"}, None),
}

EDIT_KEYS = {"line", "start", "end", "old", "new", "item"}
UNIT_KEYS = {"start", "end", "kind", "name", "vis", "cfg", "first"}
MOD_KEYS = {"name", "path", "line"}


def _is_int(value):
    # bool is an int subclass; a True line number is still malformed.
    return isinstance(value, int) and not isinstance(value, bool)


def _malformed(command, what, value):
    raise SystemExit(f"cutscan {command} returned malformed {what}: {value!r}")


def check_edit(command, edit):
    """Validate one widen edit's types and ranges (not its position)."""
    if not isinstance(edit, dict) or set(edit) != EDIT_KEYS:
        _malformed(command, "edit", edit)
    line, start, end = edit["line"], edit["start"], edit["end"]
    if not (_is_int(line) and _is_int(start) and _is_int(end)):
        _malformed(command, "edit offsets", edit)
    if line < 1 or start < 0 or end < start:
        _malformed(command, "edit offsets", edit)
    for key in ("old", "new", "item"):
        if not isinstance(edit[key], str):
            _malformed(command, "edit text", edit)


def check_unit(command, unit):
    """Validate one items/members row's types and ranges."""
    if not isinstance(unit, dict) or set(unit) != UNIT_KEYS:
        _malformed(command, "row", unit)
    start, end = unit["start"], unit["end"]
    if not (_is_int(start) and _is_int(end)):
        _malformed(command, "row span", unit)
    if start < 1 or end < start:
        _malformed(command, "row span", unit)
    for key in ("kind", "name", "vis", "first"):
        if not isinstance(unit[key], str):
            _malformed(command, "row text", unit)
    if not isinstance(unit["cfg"], list) or not all(
        isinstance(entry, str) for entry in unit["cfg"]
    ):
        _malformed(command, "row cfg", unit)


def check_mod(command, row):
    """Validate one mods row's types and ranges."""
    if not isinstance(row, dict) or set(row) != MOD_KEYS:
        _malformed(command, "row", row)
    if not isinstance(row["name"], str):
        _malformed(command, "row name", row)
    if row["path"] is not None and not isinstance(row["path"], str):
        _malformed(command, "row path", row)
    if not _is_int(row["line"]) or row["line"] < 1:
        _malformed(command, "row line", row)


def check_schema(command, data):
    """Refuse a success record that does not match its schema."""
    entry = SCHEMAS.get(command)
    if entry is None:
        raise SystemExit(f"cutscan {command}: no success schema known")
    keys, kind = entry
    if not isinstance(data, dict) or set(data) != keys:
        raise SystemExit(
            f"cutscan {command} returned a malformed success record: {data!r}"
        )
    if command == "check":
        if data["ok"] is not True:
            raise SystemExit(
                f"cutscan check returned a malformed success record: {data!r}"
            )
        return
    if command == "depcheck":
        # No cutter command consumes depcheck today; the schema is
        # validated anyway so a future consumer inherits a typed
        # boundary. `files` is at least 1: a successful depcheck
        # mapped the crate root itself.
        if (
            data["ok"] is not True
            or not _is_int(data["files"])
            or data["files"] < 1
        ):
            raise SystemExit(
                f"cutscan depcheck returned a malformed success record: {data!r}"
            )
        return
    rows = data[next(iter(keys))]
    if not isinstance(rows, list):
        raise SystemExit(
            f"cutscan {command} returned a malformed success record: {data!r}"
        )
    checkers = {
        "items": check_unit,
        "members": check_unit,
        "widen": check_edit,
        "mods": check_mod,
    }
    for row in rows:
        checkers[command](command, row)


def check_spans_within(command, units, line_count):
    """Refuse items/members rows past the scanned file's last line.

    Type and range checks live in `check_unit`; only the caller knows
    the file length, so the bound is enforced here, before use.
    """
    for unit in units:
        if unit["end"] > line_count:
            raise SystemExit(
                f"cutscan {command} returned a row past end of file "
                f"({unit['start']}-{unit['end']} of {line_count} lines): "
                f"{unit!r}"
            )


def run_cutscan(*args):
    """Run cutscan, returning schema-checked JSON or failing closed."""
    try:
        done = subprocess.run(
            [str(cutscan_bin()), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError as error:
        raise SystemExit(f"cutscan failed to start: {error}")
    if done.returncode != 0:
        raise SystemExit(f"cutscan {' '.join(args)} failed:\n{done.stderr.strip()}")
    try:
        data = json.loads(done.stdout)
    except json.JSONDecodeError as error:
        raise SystemExit(f"cutscan returned bad JSON: {error}")
    check_schema(args[0], data)
    return data


def header_end_of(lines):
    """End (exclusive, 0-based) of the file header: leading `//!`,
    `#![...]` and blank lines never belong to the first item."""
    end = 0
    for line in lines:
        stripped = line.strip()
        if stripped == "" or stripped.startswith("//!") or stripped.startswith("#!"):
            end += 1
        else:
            break
    return end


def notes_for(body, member):
    """Heuristic flags over span text (no parsing, informational)."""
    notes = []
    if "super::" in body:
        notes.append("super::")
    if "module_path!" in body:
        notes.append("module_path!")
    if not member:
        if "macro_rules!" in body:
            notes.append("macro_rules!")
        if "include!" in body or "include_str!" in body or "include_bytes!" in body:
            notes.append("include!")
    return notes


def print_units(units, lines, member):
    for unit in units:
        body = "\n".join(lines[unit["start"] - 1 : unit["end"]])
        notes = notes_for(body, member)
        cfg = ",".join(unit["cfg"]) if unit["cfg"] else "-"
        print(
            f"{unit['start']}-{unit['end']}\t{unit['end'] - unit['start'] + 1}"
            f"\t{unit['kind']}\t{unit['name']}\t{unit['vis'] or '-'}\t{cfg}"
            f"\t{','.join(notes) or '-'}"
        )
        print(f"#\t{unit['first']}")


def cmd_members(path, start, end):
    try:
        int(start)
        int(end)
    except ValueError:
        raise SystemExit("usage: cut-items.py members <file.rs> <start> <end>")
    members = run_cutscan("members", path, str(start), str(end))["members"]
    lines = lines_of(Path(path).read_text())
    check_spans_within("members", members, len(lines))
    print(f"# {path} block {start}-{end}: {len(members)} members")
    print_units(members, lines, True)


def cmd_items(path):
    text = Path(path).read_text()
    lines = lines_of(text)
    items = run_cutscan("items", path)["items"]
    check_spans_within("items", items, len(lines))
    print(
        f"# {path}: {len(lines)} lines, "
        f"header 1-{header_end_of(lines)}, {len(items)} top-level items"
    )
    print("# start-end\tlines\tkind\tname\tvis\tcfg\tnotes")
    print_units(items, lines, False)


def lines_of(text):
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def load_recipe(path):
    with open(path, "rb") as handle:
        recipe = tomllib.load(handle)
    if recipe.get("schema") != SCHEMA:
        raise SystemExit(f"{path}: want schema {SCHEMA!r}")
    if not recipe.get("root"):
        raise SystemExit(f"{path}: missing root")
    if not recipe.get("child"):
        raise SystemExit(f"{path}: no [[child]] entries")
    return recipe


def default_child_path(root, name):
    stem = Path(root)
    return str(stem.parent / stem.stem / f"{name}.rs")


def cmd_cut(recipe_path, dry_run):
    recipe = load_recipe(recipe_path)
    # Run from the repository root: relative paths resolve from cwd, so
    # recipes may live outside the tree (lane working files).
    base = Path.cwd()
    root = recipe["root"]
    root_path = Path(root) if Path(root).is_absolute() else base / root
    lines = lines_of(root_path.read_text())
    if (
        len(lines) < 2
        or not lines[0].startswith("//!")
        or not lines[1].startswith("//!")
    ):
        raise SystemExit(f"{root}: first two lines are not the SPDX header")
    spdx = lines[:2]
    # Validate spans: in range, ordered, disjoint.
    claimed = []
    for child in recipe["child"]:
        for span in child.get("spans", []):
            start, end = span
            if not (1 <= start <= end <= len(lines)):
                raise SystemExit(f"{root}: span [{start}, {end}] out of range")
            claimed.append((start, end, child["name"]))
    claimed.sort()
    for (start_a, end_a, name_a), (start_b, _, name_b) in zip(claimed, claimed[1:]):
        if start_b <= end_a:
            raise SystemExit(
                f"{root}: spans overlap: {name_a} ends {end_a}, "
                f"{name_b} starts {start_b}"
            )
    decl = recipe.get("decl", {})
    form = decl.get("form", "plain")
    if form not in ("plain", "path"):
        raise SystemExit(f"decl.form is {form!r}, want plain|path")
    stem = Path(root).stem
    planned = []
    built = {}  # dest -> planned text (same-run create/append chaining)
    # The split-from header names the parent module: the cut root,
    # or the facade root when decl/facade land elsewhere (sibling
    # splits: split_sources requires the header parent to declare
    # the child).
    header_parent = recipe.get("facade_root") or root
    for child in recipe["child"]:
        name = child["name"]
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
            raise SystemExit(f"bad child name {name!r}")
        rel = child.get("file") or default_child_path(root, name)
        dest = Path(rel) if Path(rel).is_absolute() else base / rel
        appending = bool(child.get("append"))
        if appending and not dest.exists() and dest not in built:
            raise SystemExit(f"append to missing {dest}")
        if dest.exists() and not appending:
            raise SystemExit(f"refusing to overwrite existing {dest}")
        if not appending and dest in built:
            raise SystemExit(f"duplicate create of {dest}")
        spans = [(start, end) for start, end in child.get("spans", [])]
        if child.get("vis_up"):
            widen_child_lines(
                root,
                root_path,
                lines,
                spans,
                child.get("pub_super_to", "pub(in crate::discovery)"),
                name,
            )
        elif spans:
            check_child_spans(root_path, spans)
        parts = []
        for start, end in spans:
            parts.append("\n".join(lines[start - 1 : end]).strip("\n"))
        body = "\n\n\n".join(parts)
        if child.get("strip_last"):
            n = child["strip_last"]
            kept_body = body.split("\n")
            body = "\n".join(kept_body[: len(kept_body) - n])
        header = child.get("header", [])
        footer = child.get("footer", [])
        if header or footer:
            body = "\n".join(header + ["", body, ""] + footer)
        for old, new in child.get("replace", []):
            if body.count(old) != 1:
                raise SystemExit(
                    f"{name}: replacement {old[:60]!r} found "
                    f"{body.count(old)} times, want exactly once"
                )
            body = body.replace(old, new, 1)
        if appending:
            if dest in built:
                prior = lines_of(built[dest])
            else:
                prior = lines_of(dest.read_text())
            while prior and prior[-1].strip() == "":
                prior.pop()
            text = "\n".join(prior) + "\n\n\n" + body + "\n"
        elif child.get("use_super", True):
            text = (
                "\n".join(spdx)
                + "\n"
                + SPLIT_ATTR
                + header_parent
                + "\n\nuse super::*;\n\n"
                + body
                + "\n"
            )
        else:
            text = (
                "\n".join(spdx) + "\n" + SPLIT_ATTR + header_parent
                + "\n\n" + body + "\n"
            )
        planned.append((name, dest, text, child))
        built[dest] = text

    def decl_lines(child):
        attrs = child.get("attrs", [])
        modvis = child.get("modvis", "")
        prefix = f"{modvis} " if modvis else ""
        if form == "path":
            return attrs + [
                f'#[path = "{stem}/{child["name"]}.rs"]',
                f"{prefix}mod {child['name']};",
            ]
        return attrs + [f"{prefix}mod {child['name']};"]

    # Root rewrite: drop claimed lines, insert decl and facade lines.
    drop = set()
    for start, end, _ in claimed:
        drop.update(range(start - 1, end))
    kept = [line for idx, line in enumerate(lines) if idx not in drop]
    for child in recipe["child"]:
        if child.get("unwrap"):
            if child.get("attrs"):
                raise SystemExit(
                    f"{root}: {child['name']}: attrs with unwrap "
                    "would duplicate the kept attributes"
                )
            kept = replace_line(
                kept,
                child["unwrap"],
                decl_lines(child),
                root,
                f"unwrap {child['name']}",
            )
    mod_lines = []
    for child in recipe["child"]:
        if child.get("unwrap") or child.get("no_decl"):
            if child.get("no_decl") and not child.get("append"):
                raise SystemExit(
                    f"{root}: {child['name']}: no_decl without append "
                    "would leave the new file undeclared"
                )
            continue
        mod_lines.extend(decl_lines(child))
    facade_lines = []
    for child in recipe["child"]:
        if child.get("no_facade"):
            continue
        vis = child.get("vis", "")
        prefix = f"{vis} " if vis else ""
        facade_lines.append(f"{prefix}use self::{child['name']}::*;")
    facade_lines.extend(recipe.get("facade", {}).get("extra", []))
    facade_target = recipe.get("facade_root") or root
    facade_path = (
        Path(facade_target) if Path(facade_target).is_absolute()
        else base / facade_target
    )
    if facade_target == root:
        anchor_lines = kept
    else:
        anchor_lines = lines_of(facade_path.read_text())
    if mod_lines and decl.get("after"):
        if decl["after"] == "<EOF>":
            if anchor_lines and anchor_lines[-1].strip() != "":
                anchor_lines.append("")
            anchor_lines.extend(mod_lines)
        else:
            anchor_lines = insert_after(
                anchor_lines, decl["after"], mod_lines,
                facade_target, "decl.after",
            )
    elif mod_lines:
        raise SystemExit(f"{facade_target}: children without unwrap need decl.after")
    if facade_lines:
        if not recipe.get("facade", {}).get("after"):
            raise SystemExit(f"{facade_target}: facade lines need facade.after")
        anchor_lines = insert_after(
            anchor_lines, recipe["facade"]["after"], facade_lines,
            facade_target, "facade.after",
        )
    root_text = "\n".join(kept) + "\n"
    if facade_target == root:
        root_text = "\n".join(anchor_lines) + "\n"
        facade_text = None
    else:
        facade_text = "\n".join(anchor_lines) + "\n"
    if dry_run:
        print(
            f"# dry run: {len(planned)} children, "
            f"{len(lines) - len(kept)} root lines moved"
        )
        for name, dest, text, child in planned:
            mode = "append" if child.get("append") else "create"
            print(f"# {dest}: {len(text.splitlines())} lines <- {name} ({mode})")
        if facade_text is not None:
            print(f"# facade lines target {facade_target}")
        return
    for _, dest, text, _ in planned:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text)
    root_path.write_text(root_text)
    if facade_text is not None and facade_path.read_text() != facade_text:
        facade_path.write_text(facade_text)
    print(f"cut {root}: {len(planned)} children, {len(lines) - len(kept)} lines moved")
    for name, dest, text, _ in planned:
        print(f"  {dest}: {len(text.splitlines())} lines")


def check_child_spans(root_path, spans):
    """Validate span boundaries for a child without visibility edits."""
    args = ["check", str(root_path)]
    args.extend(f"{start}:{end}" for start, end in spans)
    run_cutscan(*args)


def widen_child_lines(root, root_path, lines, spans, pub_super_to, name):
    """Apply R7 visibility edits (from cutscan) to the moved lines.

    Edits address original file lines, so they apply before spans are
    sliced. Every edit is verified byte-exact before replacement;
    anything unexpected aborts the cut.
    """
    if not spans:
        return
    args = ["widen", str(root_path), pub_super_to]
    args.extend(f"{start}:{end}" for start, end in spans)
    edits = run_cutscan(*args)["edits"]
    by_line = {}
    for edit in edits:
        by_line.setdefault(edit["line"], []).append(edit)
    for lineno, group in by_line.items():
        if not (1 <= lineno <= len(lines)):
            raise SystemExit(f"{root}: {name}: edit past line {lineno}")
        raw = lines[lineno - 1].encode("utf-8")
        for edit in sorted(group, key=lambda item: item["start"], reverse=True):
            start, end = edit["start"], edit["end"]
            if end > len(raw):
                raise SystemExit(
                    f"{root}: {name}: line {lineno} edit past end of line "
                    f"({start}:{end} on {len(raw)} bytes)"
                )
            want = edit["old"].encode("utf-8")
            if raw[start:end] != want:
                raise SystemExit(
                    f"{root}: {name}: line {lineno} changed under cutscan: "
                    f"want {want!r}"
                )
            raw = raw[:start] + edit["new"].encode("utf-8") + raw[end:]
        lines[lineno - 1] = raw.decode("utf-8")


def replace_line(kept, old, new_lines, root, where):
    hits = [idx for idx, line in enumerate(kept) if line == old]
    if len(hits) != 1:
        raise SystemExit(
            f"{root}: line {old!r} ({where}) found {len(hits)} times, want exactly once"
        )
    at = hits[0]
    return kept[:at] + new_lines + kept[at + 1 :]


def insert_after(kept, anchor, new_lines, root, where):
    hits = [idx for idx, line in enumerate(kept) if line == anchor]
    if len(hits) != 1:
        raise SystemExit(
            f"{root}: anchor {anchor!r} ({where}) found {len(hits)} times, "
            "want exactly once"
        )
    at = hits[0]
    return kept[: at + 1] + [""] + new_lines + kept[at + 1 :]


def main(argv):
    if len(argv) < 3 or argv[1] not in ("items", "members", "cut"):
        raise SystemExit(
            "usage: cut-items.py items <file.rs> | "
            "members <file.rs> <start> <end> | "
            "cut <recipe.toml> [--dry-run]"
        )
    if argv[1] == "items":
        cmd_items(argv[2])
    elif argv[1] == "members":
        if len(argv) < 5:
            raise SystemExit("usage: cut-items.py members <file.rs> <start> <end>")
        cmd_members(argv[2], argv[3], argv[4])
    else:
        cmd_cut(argv[2], "--dry-run" in argv[3:])


if __name__ == "__main__":
    main(sys.argv)
