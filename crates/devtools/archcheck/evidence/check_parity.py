#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Verify regenerated real-tree parity outputs against committed
expectations (see evidence/README.md). Fails loudly on any
difference; timings are recorded, never asserted.
"""
import argparse
import json
import os
import sys
from collections import Counter


def load_items(path):
    with open(path) as handle:
        return json.load(handle)["items"]


def relpath(file, tree_root):
    prefix = os.path.join(tree_root, "")
    if file.startswith(prefix):
        return os.path.relpath(file, tree_root)
    return file


def check_layers(old_path, new_path, expected_path):
    with open(old_path) as handle:
        old = json.load(handle)
    with open(new_path) as handle:
        new = json.load(handle)
    with open(expected_path) as handle:
        expected = json.load(handle)
    problems = []
    if old["edges"] != new["edges"]:
        problems.append(
            f"layers: old/new differ "
            f"({len(old['edges'])} vs {len(new['edges'])} edges)"
        )
    if new["edges"] != expected["edges"]:
        problems.append(
            f"layers: new differs from committed expectation "
            f"({len(new['edges'])} vs {len(expected['edges'])} edges)"
        )
    return problems


def check_api(old_path, new_path, expected_path, tree_root, canon):
    sys.path.insert(0, os.path.dirname(os.path.abspath(canon)))
    import canon_sig

    old_items = load_items(old_path)
    new_items = load_items(new_path)
    with open(expected_path) as handle:
        expected = json.load(handle)

    def key(item):
        return (
            item["path"],
            item["kind"],
            relpath(item["file"], tree_root),
            item["line"],
        )

    old_keys = Counter(key(i) for i in old_items)
    new_keys = Counter(key(i) for i in new_items)
    # Rows only the old inventory lists (multiset difference).
    dropped = list((old_keys - new_keys).elements())
    added = list((new_keys - old_keys).elements())
    problems = []
    if sorted(map(list, dropped)) != sorted(expected["dropped"]):
        problems.append(
            f"api: dropped rows differ: got {len(dropped)}, "
            f"expected {len(expected['dropped'])}"
        )
        for row in sorted(set(dropped) - set(map(tuple, expected["dropped"]))):
            problems.append(f"api: unexpected dropped row: {row}")
        for row in sorted(set(map(tuple, expected["dropped"])) - set(dropped)):
            problems.append(f"api: missing dropped row: {row}")
    if added:
        problems.append(f"api: {len(added)} unexpected new-only rows, e.g. {added[0]}")

    # Signature proof over the surviving rows, paired per key.
    by_key_old = {}
    for item in old_items:
        by_key_old.setdefault((item["path"], item["kind"]), []).append(item)
    by_key_new = {}
    for item in new_items:
        by_key_new.setdefault((item["path"], item["kind"]), []).append(item)
    bad = []
    proven = 0
    for k in sorted(set(by_key_old) & set(by_key_new)):
        olds = sorted(by_key_old[k], key=lambda i: (i["file"], i["line"]))
        news = sorted(by_key_new[k], key=lambda i: (i["file"], i["line"]))
        if len(olds) != len(news):
            # Row-count differences are covered by the dropped/added
            # check above; only pair what survives on both sides.
            pair = min(len(olds), len(news))
            olds, news = olds[:pair], news[:pair]
        for o_item, n_item in zip(olds, news):
            if (
                o_item["file"] != n_item["file"]
                or o_item["line"] != n_item["line"]
            ):
                continue
            proven += 1
            if o_item["signature"] == n_item["signature"]:
                continue
            reason = canon_sig.check_item(o_item["signature"], n_item["signature"])
            if reason is not None:
                bad.append((k, reason))
    if bad:
        problems.append(f"api: {len(bad)} signature mismatches, e.g. {bad[0]}")
    if proven != expected["proven_same_source"]:
        problems.append(
            f"api: proven count {proven} != expected {expected['proven_same_source']}"
        )
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--old-api", required=True)
    parser.add_argument("--new-api", required=True)
    parser.add_argument("--old-layers", required=True)
    parser.add_argument("--new-layers", required=True)
    parser.add_argument("--expected", required=True)
    parser.add_argument("--canon", required=True)
    parser.add_argument("--tree-root", required=True)
    args = parser.parse_args()
    problems = []
    problems += check_layers(
        args.old_layers,
        args.new_layers,
        os.path.join(args.expected, "layers.json"),
    )
    problems += check_api(
        args.old_api,
        args.new_api,
        os.path.join(args.expected, "api.json"),
        args.tree_root,
        args.canon,
    )
    for problem in problems:
        print(f"check_parity: {problem}")
    if problems:
        return 1
    print(
        f"check_parity: api and layers match committed expectations "
        f"({args.expected})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
