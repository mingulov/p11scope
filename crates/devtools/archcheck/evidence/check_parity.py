#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Check real-tree old-vs-new parity for the archcheck RA replacement.

Compares one old/new output pair per check after normalizing the
checkout prefix, and verifies every difference belongs to an
explained class grounded in the realtree sources:

* api, old-only items: each must sit under `#[cfg(test)]` (own
  attribute or enclosing scope, read from the source file).
  New-only items fail.

Source grounding is hermetic: embedded file paths are resolved
against `--realtree` by suffix, so committed expectations recorded
under the author's checkout prefix verify on a fresh host.
* api, same-item duplicate rows: the old side may list one row per
  `#[cfg]` branch where the named item has two or more
  `#[cfg]`-branched definitions; the new side lists the compiled
  branch only. Anything else fails.
* api, same-source signature diffs: token-identical modulo
  doc-comment rendering (see `canon_sig.py`).
* api, everything else: identical path/kind/file/line/signature.
* layers: the normalized edge JSON is identical.

With `--expected DIR`, the fresh pair is additionally compared
against the committed `DIR/{old,new}-{api,layers}.json` (exact
content match modulo each side's own checkout prefix): class
parity plus replay determinism.

Usage:
    check_parity.py --realtree DIR --old-api OLD --new-api NEW \
        --old-layers OLD --new-layers NEW [--expected DIR]

Exit 0 with a summary line on parity, 1 with details otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canon_sig  # noqa: E402  (local prover, same directory)


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def norm_tree(value, prefix: str):
    """Replace the checkout prefix with $REALTREE in every string."""
    if isinstance(value, str):
        return value.replace(prefix, "$REALTREE") if prefix else value
    if isinstance(value, list):
        return [norm_tree(item, prefix) for item in value]
    if isinstance(value, dict):
        return {key: norm_tree(val, prefix) for key, val in value.items()}
    return value


def canon(doc: dict, prefix: str) -> str:
    return json.dumps(norm_tree(doc, prefix), sort_keys=True, indent=2)


def source_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8") as handle:
        return handle.read().splitlines()


def ground_path(embedded: str, realtree: str) -> str:
    """Resolve an output-embedded file path against `--realtree`.

    Committed expectations embed the author's checkout prefix, which
    does not exist on a fresh host. The realtree checkout holds the
    same tree, so an embedded path that is missing verbatim is
    re-anchored by suffix: the longest trailing component run that
    exists under the realtree wins. A path that exists verbatim is
    kept (full-replay mode), and an unresolvable one is returned
    unchanged so grounding fails loudly downstream.
    """
    if os.path.isfile(embedded):
        return embedded
    parts = embedded.replace("\\", "/").split("/")
    for skip in range(len(parts)):
        candidate = os.path.join(realtree, *parts[skip:])
        if os.path.isfile(candidate):
            return candidate
    return embedded


def has_cfg_test_above(path: str, line: int) -> bool:
    """True when a `#[cfg(test)]` attribute governs the item at `line`.

    Starts at the reported line itself (renderers anchor attributed
    items at the attribute, documented items at the doc block), then
    walks the item's own annotation block in both directions: up past
    attributes, doc comments and blank lines, and down past doc
    comments and blanks to attributes sitting between the docs and
    the item. Stops at the first code line either way, so blocks of
    neighboring items are never entered.
    """
    try:
        lines = source_lines(path)
    except OSError:
        return False

    def is_attr(text: str) -> bool:
        return text.startswith("#[") or text.startswith("#![")

    def is_filler(text: str) -> bool:
        return (text.startswith("///") or text.startswith("//!")
                or text.startswith("#") or text == "")

    idx = line - 1
    while 0 <= idx < len(lines):
        stripped = lines[idx].strip()
        if is_attr(stripped):
            if "cfg(test)" in stripped.replace(" ", ""):
                return True
            idx -= 1
            continue
        if is_filler(stripped):
            idx -= 1
            continue
        break
    idx = line
    while 0 <= idx < len(lines):
        stripped = lines[idx].strip()
        if is_attr(stripped):
            if "cfg(test)" in stripped.replace(" ", ""):
                return True
            idx += 1
            continue
        if is_filler(stripped):
            idx += 1
            continue
        break
    return False


def enclosing_cfg_test(path: str, line: int) -> bool:
    """True when an enclosing `mod`/`impl` scope carries `#[cfg(test)]`.

    Single-pass brace matcher over the file prefix: `{` opens a scope
    inheriting a pending `#[cfg(test)]`, `}` closes one. Braces in
    line comments, block comments, strings and chars are skipped.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return False
    stack: list[bool] = []
    pending = False
    line_no = 1
    i, n = 0, len(text)
    while i < n and line_no < line:
        c = text[i]
        if c == "\n":
            line_no += 1
            i += 1
            continue
        two = text[i + 1] if i + 1 < n else ""
        if c == "/" and two == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and two == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    line_no += 1
                i += 1
            i += 2
            continue
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                if i < n and text[i] == "\n":
                    line_no += 1
                i += 1
            i += 1
            continue
        if c == "'":
            if i + 2 < n and text[i + 2] == "'":
                i += 3  # 'x' char literal (covers '{', '}', etc.)
                continue
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
                if j < n and text[j] == "'":
                    j += 1
                i = j
                continue
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            i = j  # lifetime
            continue
        if c == "#":
            j = text.find("\n", i)
            attr = text[i:j if j >= 0 else n]
            if "cfg(test)" in attr.replace(" ", ""):
                pending = True
            i = n if j < 0 else j
            continue
        if c == "{":
            stack.append(pending)
            pending = False
            i += 1
            continue
        if c in ("}", ";", ","):
            if c == "}" and stack:
                stack.pop()
            pending = False
            i += 1
            continue
        i += 1
    return any(stack)


def is_cfg_test_gated(path: str, line: int) -> bool:
    return has_cfg_test_above(path, line) or enclosing_cfg_test(path, line)


def cfg_definitions(path: str, name: str) -> int:
    """Count `#[cfg]`-prefixed definitions potentially naming `name`.

    Conservative: counts definition lines mentioning the name that
    have a `#[cfg` attribute within the five lines above.
    """
    try:
        lines = source_lines(path)
    except OSError:
        return 0
    count = 0
    for idx, text in enumerate(lines):
        if name not in text:
            continue
        if not re.search(r"\b(pub\s+)?(static|fn|struct|enum|union|const|type|mod)\b", text):
            continue
        window = "\n".join(lines[max(0, idx - 5):idx])
        if "#[cfg" in window:
            count += 1
    return count


def check_api(old: dict, new: dict, realtree: str) -> list[str]:
    problems: list[str] = []
    old_items = old["items"]
    new_items = new["items"]

    def multiset(items: list[dict]) -> dict[tuple, list[dict]]:
        groups: dict[tuple, list[dict]] = {}
        for item in items:
            groups.setdefault((item["path"], item["kind"]), []).append(item)
        return groups

    old_groups, new_groups = multiset(old_items), multiset(new_items)
    same_source = 0
    identical = 0
    sig_diffs = 0
    branch_dups = 0
    for key in sorted(set(old_groups) | set(new_groups)):
        olds = list(old_groups.get(key, []))
        news = list(new_groups.get(key, []))
        # Same-source pairs match by (file, line) first.
        new_by_site: dict[tuple, list[dict]] = {}
        for item in news:
            new_by_site.setdefault((item["file"], item["line"]), []).append(item)
        leftover_old = []
        for item in olds:
            site = (item["file"], item["line"])
            if new_by_site.get(site):
                same_source += 1
                mate = new_by_site[site].pop(0)
                if item["signature"] == mate["signature"]:
                    identical += 1
                else:
                    sig_diffs += 1
                    reason = canon_sig.check_item(item["signature"], mate["signature"])
                    if reason is not None:
                        problems.append(f"signature differs for {key}: {reason}")
            else:
                leftover_old.append(item)
        leftover_new = [item for group in new_by_site.values() for item in group]
        for item in leftover_new:
            problems.append(
                f"new-only item: {key} at {item['file']}:{item['line']}")
        for item in leftover_old:
            src, line = ground_path(item["file"], realtree), item["line"]
            if is_cfg_test_gated(src, line):
                continue
            name = key[0].split("::")[-1]
            if news and cfg_definitions(src, name) >= 2:
                # Same item listed twice: one row per #[cfg] branch
                # (the new side lists the compiled branch only).
                branch_dups += 1
                continue
            problems.append(f"old-only not cfg(test): {key} at {src}:{line}")
    print(f"api: {len(old_items)} old, {len(new_items)} new, "
          f"{same_source} same-source ({identical} identical, "
          f"{sig_diffs} canon-equivalent), {branch_dups} cfg-branch dups")
    return problems


def check_layers(old: dict, new: dict, prefix: str) -> list[str]:
    old_canon = canon(old, prefix)
    new_canon = canon(new, prefix)
    edges = len(new.get("edges", new.get("items", [])))
    print(f"layers: {edges} edge groups, identical: {old_canon == new_canon}")
    if old_canon != new_canon:
        return ["layers JSON differs after prefix normalization"]
    return []


def own_prefix(doc: dict) -> str:
    """The checkout prefix one output document embeds: the api
    `crate` root or the layers `src` directory (empty when the
    document names neither)."""
    for key in ("crate", "src"):
        value = doc.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def canon_self(doc: dict) -> str:
    """Canonical form normalized against the document's own prefix,
    so outputs recorded under different checkouts compare by
    content instead of by checkout path."""
    prefix = own_prefix(doc)
    if not prefix:
        return json.dumps(doc, sort_keys=True, indent=2)
    return canon(doc, prefix)


def check_expected(fresh: dict[str, str], expected_dir: str) -> list[str]:
    """Exact content match of fresh outputs vs committed
    expectations, modulo each side's own checkout prefix."""
    problems = []
    for name, fresh_path in sorted(fresh.items()):
        committed = os.path.join(expected_dir, name)
        if not os.path.exists(committed):
            problems.append(f"expected: missing committed {name}")
            continue
        if canon_self(load(fresh_path)) != canon_self(load(committed)):
            problems.append(f"expected: fresh {name} differs from committed")
    if not problems:
        print(f"expected: fresh outputs match {expected_dir}")
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--realtree", required=True)
    parser.add_argument("--old-api", required=True)
    parser.add_argument("--new-api", required=True)
    parser.add_argument("--old-layers", required=True)
    parser.add_argument("--new-layers", required=True)
    parser.add_argument("--expected", default=None)
    args = parser.parse_args(argv)
    realtree = os.path.abspath(args.realtree)
    problems: list[str] = []
    problems += check_api(load(args.old_api), load(args.new_api), realtree)
    problems += check_layers(load(args.old_layers), load(args.new_layers), realtree)
    if args.expected:
        problems += check_expected(
            {
                "old-api.json": args.old_api,
                "new-api.json": args.new_api,
                "old-layers.json": args.old_layers,
                "new-layers.json": args.new_layers,
            },
            args.expected,
        )
    if problems:
        print("PARITY FAIL:")
        for problem in problems[:30]:
            print(f"  - {problem}")
        return 1
    print("PARITY OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
