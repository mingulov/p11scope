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

Usage:
  scripts/dev/cut-items.py items <file.rs>
  scripts/dev/cut-items.py members <file.rs> <start> <end>
  scripts/dev/cut-items.py cut <recipe.toml> [--dry-run]

Recipe (TOML, schema "p11scope-cut-items/1"):
  root = "src/discovery/caller_registry.rs"
  [decl]                      # mod lines; form is plain (default) or path
  form = "plain"
  after = "pub(crate) mod metadata;"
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
  modvis = "pub(crate)"       # visibility of the `mod` line itself
  attrs = ["#[cfg(test)]"]    # attributes above the `mod` line
  unwrap = "mod tests {"      # replace this kept line by the mod line
                              # (attrs must be empty: kept attrs stay above)
  strip_last = 1              # drop N trailing span lines in the child
  replace = [["    fn f(", "    pub(super) fn f("]]  # R7, exactly once each
"""
import re
import sys
import tomllib
from pathlib import Path

SCHEMA = "p11scope-cut-items/1"
SPLIT_ATTR = "//! split-from: "

ITEM_KEYWORDS = (
    "fn", "struct", "enum", "union", "impl", "trait", "mod", "use",
    "const", "static", "type", "extern", "macro_rules",
)


class LexError(Exception):
    pass


def lex_lines(text):
    """Per-line lexical facts: brace depth at line start, strings/comments.

    Returns (depth_at_start, code_mask) per line, where code_mask marks
    characters that are real code (not in a comment or string/char).
    Handles nested block comments, raw strings (r#"..."#), byte
    strings and char literals vs lifetimes.
    """
    lines = text.split("\n")
    depth = 0
    block = 0  # block-comment nesting
    result = []
    for line in lines:
        mask = [True] * len(line)
        i = 0
        depth_at_start = depth
        in_str = False  # "..." or b"..."
        in_raw = 0  # raw string with this many hashes, or 0
        n = len(line)
        while i < n:
            c = line[i]
            if block > 0:
                mask[i] = False
                if c == "/" and i + 1 < n and line[i + 1] == "*":
                    block += 1
                    mask[i + 1] = False
                    i += 2
                    continue
                if c == "*" and i + 1 < n and line[i + 1] == "/":
                    block -= 1
                    mask[i + 1] = False
                    i += 2
                    continue
                i += 1
                continue
            if in_raw:
                mask[i] = False
                if c == '"' and line[i + 1:i + 1 + in_raw] == "#" * in_raw:
                    for k in range(in_raw):
                        mask[i + 1 + k] = False
                    i += 1 + in_raw
                    in_raw = 0
                    continue
                i += 1
                continue
            if in_str:
                mask[i] = False
                if c == "\\":
                    if i + 1 < n:
                        mask[i + 1] = False
                    i += 2
                    continue
                if c == '"':
                    in_str = False
                i += 1
                continue
            if c == "/" and i + 1 < n and line[i + 1] == "/":
                for k in range(i, n):
                    mask[k] = False
                break
            if c == "/" and i + 1 < n and line[i + 1] == "*":
                block += 1
                mask[i] = mask[i + 1] = False
                i += 2
                continue
            if c == '"':
                in_str = True
                mask[i] = False
                i += 1
                continue
            if c in "rR" or (c in "bB" and i + 1 < n and line[i + 1] in "rR\""):
                # Possible raw string r#"..."# / br"..." or byte string b"...".
                j = i
                if line[j] in "bB":
                    j += 1
                if j < n and line[j] in "rR":
                    k = j + 1
                    while k < n and line[k] == "#":
                        k += 1
                    if k < n and line[k] == '"':
                        for t in range(i, k + 1):
                            mask[t] = False
                        in_raw = k - j - 1
                        i = k + 1
                        continue
                if c in "bB" and i + 1 < n and line[i + 1] == '"':
                    mask[i] = mask[i + 1] = False
                    in_str = True
                    i += 2
                    continue
                i += 1
                continue
            if c == "'":
                # Char literal 'x' / escape / codepoint, else a lifetime.
                m = re.match(r"'(?:\\u\{[0-9a-fA-F]+\}|\\.|[^'\\])'", line[i:])
                if m:
                    for t in range(i, i + len(m.group(0))):
                        mask[t] = False
                    i += len(m.group(0))
                    continue
                i += 1
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth < 0:
                    raise LexError(f"unbalanced brace near: {line.strip()[:60]}")
            i += 1
        result.append((depth_at_start, mask))
    if block != 0 or in_str or in_raw:
        raise LexError("unterminated comment or string")
    if depth != 0:
        raise LexError(f"unbalanced braces at end of file (depth {depth})")
    return result


def code_text(line, mask):
    return "".join(c for c, m in zip(line, mask) if m)


def top_items(text):
    """Split file text into top-level items.

    Returns a list of dicts: start/end (1-based inclusive line numbers),
    kind, name, vis, cfg, first (first code line). Leading attributes,
    doc comments and full-line comments travel with the item below (R1).
    File-top `//!` / `#![...]` header lines stay outside every item.
    """
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    lexed = lex_lines(text)
    items = []
    i = 0
    n = len(lines)
    # File header: leading //! and #! lines plus blanks.
    while i < n:
        stripped = lines[i].strip()
        if stripped == "" or stripped.startswith("//!") or stripped.startswith("#!"):
            i += 1
        else:
            break
    header_end = i
    while i < n:
        # Skip blank lines between items (separators stay in the root).
        while i < n and lines[i].strip() == "":
            i += 1
        if i >= n:
            break
        depth_at_start, _ = lexed[i]
        if depth_at_start != 0:
            raise LexError(f"line {i + 1} starts at depth {depth_at_start}")
        start = i
        # Absorb leading trivia: attributes, doc comments, comments.
        # (The first code line decides the kind.)
        code_idx = None
        j = i
        while j < n:
            stripped = lines[j].strip()
            if stripped == "" or stripped.startswith("#[") \
                    or stripped.startswith("///") or stripped.startswith("//"):
                j += 1
                continue
            code_idx = j
            break
        if code_idx is None:
            raise LexError(f"trivia without an item near line {i + 1}")
        first_code = code_text(lines[code_idx], lexed[code_idx][1]).strip()
        # Find the item end: the first line (from code_idx) whose scan
        # leaves depth 0 via `}` not followed by `;`, or a `;` at depth 0.
        depth = 0
        end = None
        k = code_idx
        while k < n:
            line = lines[k]
            _, mask = lexed[k]
            t = 0
            while t < len(line):
                if not mask[t]:
                    t += 1
                    continue
                c = line[t]
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        # Trailing `;` means an expression brace
                        # (const/static/type with a struct literal).
                        rest = "".join(
                            ch for ch, m in zip(line[t + 1:], mask[t + 1:]) if m
                        ).strip()
                        if not rest.startswith(";"):
                            end = k
                            break
                elif c == ";" and depth == 0:
                    end = k
                    break
                t += 1
            if end is not None:
                break
            k += 1
        if end is None:
            raise LexError(f"item starting at line {start + 1} never ends")
        trivia = "\n".join(lines[start:code_idx])
        kind, name, vis = classify(first_code)
        cfg = sorted(set(re.findall(r"#\[cfg\([^]]*\)", trivia)))
        items.append({
            "start": start + 1, "end": end + 1, "kind": kind,
            "name": name, "vis": vis, "cfg": cfg, "first": first_code[:100],
        })
        i = end + 1
    return header_end, items


def classify(first_code):
    """(kind, name, vis) from an item's first code line."""
    vis = ""
    rest = first_code
    m = re.match(r"pub(\([^)]*\))?\s+", rest)
    if m:
        vis = m.group(0).strip()
        rest = rest[m.end():]
    rest = re.sub(r"^unsafe\s+(?=(?:fn|impl|trait|mod|extern)\b)", "", rest)
    rest = re.sub(r"^async\s+(?=(?:fn)\b)", "", rest)
    rest = re.sub(r"^const\s+(?=(?:fn)\b)", "", rest)
    rest = re.sub(r"^auto\s+(?=(?:trait)\b)", "", rest)
    for kind in ITEM_KEYWORDS:
        if rest == kind or rest.startswith((kind + " ", kind + "(",
                                            kind + "!", kind + "<")):
            tail = rest[len(kind):].lstrip(" !")
            if kind == "impl":
                # Name the self type: after `for`, else the header.
                tail = tail.split("{")[0]
                if " for " in f" {tail} ":
                    name = tail.rsplit(" for ", 1)[1].strip()
                else:
                    name = re.sub(r"<.*", "", tail).strip() or tail.strip()
                    name = " ".join(name.split())
            elif kind in ("use", "extern"):
                name = " ".join(tail.split())[:60]
            else:
                mt = re.match(r"[A-Za-z_][A-Za-z0-9_]*", tail)
                name = mt.group(0) if mt else tail[:40]
            return kind, name, vis
    return "?", rest[:40], vis


def block_members(text, start, end):
    """Member spans inside one braced block (impl, trait, mod, enum...).

    `start`/`end` are 1-based inclusive line numbers of the block item.
    Returns member dicts like top_items (absolute line numbers).
    """
    lines = lines_of(text)
    block = "\n".join(lines[start - 1:end])
    lexed = lex_lines(block)
    depths = [d for d, _ in lexed]
    inner = [idx for idx, d in enumerate(depths) if d == 1]
    if not inner:
        return []
    # Members live at depth 1; the block header/close brace are depth 0.
    # (The close-brace line starts at depth 1, so exclude the span's
    # final line, which is always the block close.)
    members = []
    i = inner[0]
    last = min(inner[-1], len(lexed) - 2)
    while i <= last:
        while i <= last and lines[start - 1 + i].strip() == "":
            i += 1
        if i > last:
            break
        if depths[i] != 1:
            raise LexError(f"line {start + i} starts at depth {depths[i]}")
        begin = i
        code_idx = None
        j = i
        while j <= last:
            stripped = lines[start - 1 + j].strip()
            if stripped == "" or stripped.startswith("#[") \
                    or stripped.startswith("///") or stripped.startswith("//"):
                j += 1
                continue
            code_idx = j
            break
        if code_idx is None:
            raise LexError(f"trivia without a member near line {start + i}")
        first_code = code_text(lines[start - 1 + code_idx],
                               lexed[code_idx][1]).strip()
        depth = 0
        mend = None
        k = code_idx
        while k <= last:
            line = lines[start - 1 + k]
            _, mask = lexed[k]
            t = 0
            while t < len(line):
                if not mask[t]:
                    t += 1
                    continue
                c = line[t]
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        rest = "".join(
                            ch for ch, m in zip(line[t + 1:], mask[t + 1:])
                            if m).strip()
                        if not rest.startswith(";"):
                            mend = k
                            break
                    if depth < 0:
                        break
                elif c == ";" and depth == 0:
                    mend = k
                    break
                t += 1
            if mend is not None or depth < 0:
                break
            k += 1
        if mend is None:
            raise LexError(f"member starting at line {start + begin} never ends")
        trivia = "\n".join(lines[start - 1 + begin:start - 1 + code_idx])
        kind, name, vis = classify(first_code)
        cfg = sorted(set(re.findall(r"#\[cfg\([^]]*\)", trivia)))
        span = lines[start - 1 + begin:start + mend]
        body = "\n".join(span)
        notes = []
        if "super::" in body:
            notes.append("super::")
        if "module_path!" in body:
            notes.append("module_path!")
        members.append({
            "start": start + begin, "end": start + mend, "kind": kind,
            "name": name, "vis": vis, "cfg": cfg, "first": first_code[:100],
            "notes": notes,
        })
        i = mend + 1
    return members


def cmd_members(path, start, end):
    text = Path(path).read_text()
    members = block_members(text, int(start), int(end))
    print(f"# {path} block {start}-{end}: {len(members)} members")
    for m in members:
        cfg = ",".join(m["cfg"]) if m["cfg"] else "-"
        print(f"{m['start']}-{m['end']}\t{m['end'] - m['start'] + 1}"
              f"\t{m['kind']}\t{m['name']}\t{m['vis'] or '-'}\t{cfg}"
              f"\t{','.join(m['notes']) or '-'}")
        print(f"#\t{m['first']}")


def cmd_items(path):
    text = Path(path).read_text()
    header_end, items = top_items(text)
    print(f"# {path}: {len(lines_of(text))} lines, "
          f"header 1-{header_end}, {len(items)} top-level items")
    print("# start-end\tlines\tkind\tname\tvis\tcfg\tnotes")
    for it in items:
        span = text.split("\n")[it["start"] - 1:it["end"]]
        body = "\n".join(span)
        notes = []
        if "super::" in body:
            notes.append("super::")
        if "module_path!" in body:
            notes.append("module_path!")
        if "macro_rules!" in body:
            notes.append("macro_rules!")
        if "include!" in body or "include_str!" in body or "include_bytes!" in body:
            notes.append("include!")
        cfg = ",".join(it["cfg"]) if it["cfg"] else "-"
        print(f"{it['start']}-{it['end']}\t{it['end'] - it['start'] + 1}"
              f"\t{it['kind']}\t{it['name']}\t{it['vis'] or '-'}\t{cfg}"
              f"\t{','.join(notes) or '-'}")
        print(f"#\t{it['first']}")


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
    if len(lines) < 2 or not lines[0].startswith("//!") or not lines[1].startswith("//!"):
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
                f"{name_b} starts {start_b}")
    decl = recipe.get("decl", {})
    form = decl.get("form", "plain")
    if form not in ("plain", "path"):
        raise SystemExit(f"decl.form is {form!r}, want plain|path")
    stem = Path(root).stem
    planned = []
    for child in recipe["child"]:
        name = child["name"]
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
            raise SystemExit(f"bad child name {name!r}")
        rel = child.get("file") or default_child_path(root, name)
        dest = Path(rel) if Path(rel).is_absolute() else base / rel
        if dest.exists():
            raise SystemExit(f"refusing to overwrite existing {dest}")
        parts = []
        for start, end in child.get("spans", []):
            parts.append("\n".join(lines[start - 1:end]).strip("\n"))
        body = "\n\n\n".join(parts)
        if child.get("strip_last"):
            n = child["strip_last"]
            kept_body = body.split("\n")
            body = "\n".join(kept_body[:len(kept_body) - n])
        header = child.get("header", [])
        footer = child.get("footer", [])
        if header or footer:
            body = "\n".join(header + ["", body, ""] + footer)
        if child.get("vis_up"):
            body = vis_up(body, child.get("pub_super_to",
                                           "pub(in crate::discovery)"))
        for old, new in child.get("replace", []):
            if body.count(old) != 1:
                raise SystemExit(
                    f"{name}: replacement {old[:60]!r} found "
                    f"{body.count(old)} times, want exactly once")
            body = body.replace(old, new, 1)
        if child.get("use_super", True):
            text = "\n".join(spdx) + "\n" + SPLIT_ATTR + root + "\n\nuse super::*;\n\n" \
                + body + "\n"
        else:
            text = "\n".join(spdx) + "\n" + SPLIT_ATTR + root + "\n\n" + body + "\n"
        planned.append((name, dest, text, child))
    def decl_lines(child):
        attrs = child.get("attrs", [])
        modvis = child.get("modvis", "")
        prefix = f"{modvis} " if modvis else ""
        if form == "path":
            return attrs + [f'#[path = "{stem}/{child["name"]}.rs"]',
                            f"{prefix}mod {child['name']};"]
        return attrs + [f"{prefix}mod {child['name']};"]

    # Root rewrite: drop claimed lines, insert decl and facade lines.
    drop = set()
    for start, end, _ in claimed:
        drop.update(range(start - 1, end))
    kept = [line for idx, line in enumerate(lines) if idx not in drop]
    for child in recipe["child"]:
        if child.get("unwrap"):
            if child.get("attrs"):
                raise SystemExit(f"{root}: {child['name']}: attrs with unwrap "
                                 "would duplicate the kept attributes")
            kept = replace_line(kept, child["unwrap"], decl_lines(child),
                                root, f"unwrap {child['name']}")
    mod_lines = []
    for child in recipe["child"]:
        if not child.get("unwrap"):
            mod_lines.extend(decl_lines(child))
    facade_lines = []
    for child in recipe["child"]:
        if child.get("no_facade"):
            continue
        vis = child.get("vis", "")
        prefix = f"{vis} " if vis else ""
        facade_lines.append(f"{prefix}use self::{child['name']}::*;")
    facade_lines.extend(recipe.get("facade", {}).get("extra", []))
    if mod_lines and decl.get("after"):
        kept = insert_after(kept, decl["after"], mod_lines, root, "decl.after")
    elif mod_lines:
        raise SystemExit(f"{root}: children without unwrap need decl.after")
    if facade_lines:
        if not recipe.get("facade", {}).get("after"):
            raise SystemExit(f"{root}: facade lines need facade.after")
        kept = insert_after(kept, recipe["facade"]["after"], facade_lines,
                            root, "facade.after")
    root_text = "\n".join(kept) + "\n"
    if dry_run:
        print(f"# dry run: {len(planned)} children, "
              f"{len(lines) - len(kept)} root lines moved")
        for name, dest, text, _ in planned:
            print(f"# {dest}: {len(text.splitlines())} lines <- {name}")
        return
    for _, dest, text, _ in planned:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text)
    root_path.write_text(root_text)
    print(f"cut {root}: {len(planned)} children, "
          f"{len(lines) - len(kept)} lines moved")
    for name, dest, text, _ in planned:
        print(f"  {dest}: {len(text.splitlines())} lines")


def vis_up(body, pub_super_to):
    """Re-express visibility for moved items (R7, blanket form).

    private -> pub(super); pub(super) -> the named scope. Every moved
    private item widens uniformly instead of by use analysis.
    """
    out = []
    for line in body.split("\n"):
        if "pub(super)" in line:
            line = line.replace("pub(super)", pub_super_to)
        else:
            line = re.sub(r"^(\s{4})(unsafe\s+|async\s+|const\s+)?fn ",
                          r"\1pub(super) \2fn ", line, count=1)
            line = re.sub(r"^(unsafe\s+|async\s+|const\s+)?fn ",
                          r"pub(super) \1fn ", line, count=1)
            line = re.sub(r"^(struct|enum|union|trait|type|static|mod) ",
                          r"pub(super) \1 ", line, count=1)
            line = re.sub(r"^const (?!_)", "pub(super) const ", line, count=1)
        out.append(line)
    return "\n".join(out)


def replace_line(kept, old, new_lines, root, where):
    hits = [idx for idx, line in enumerate(kept) if line == old]
    if len(hits) != 1:
        raise SystemExit(
            f"{root}: line {old!r} ({where}) found {len(hits)} times, "
            "want exactly once")
    at = hits[0]
    return kept[:at] + new_lines + kept[at + 1:]


def insert_after(kept, anchor, new_lines, root, where):
    hits = [idx for idx, line in enumerate(kept) if line == anchor]
    if len(hits) != 1:
        raise SystemExit(
            f"{root}: anchor {anchor!r} ({where}) found {len(hits)} times, "
            "want exactly once")
    at = hits[0]
    return kept[:at + 1] + [""] + new_lines + kept[at + 1:]


def main(argv):
    if len(argv) < 3 or argv[1] not in ("items", "members", "cut"):
        raise SystemExit("usage: cut-items.py items <file.rs> | "
                         "members <file.rs> <start> <end> | "
                         "cut <recipe.toml> [--dry-run]")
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
