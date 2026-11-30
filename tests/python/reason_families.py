#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Skipped-row reason families dispatched by the release checker.

`bounded_skip` in scripts/check-capture-evidence.py is the single
acceptance choke for `evidence.skipped` rows: each subject branch
loads exactly one reason family. This helper derives that family set
mechanically (AST over the checker's own dispatch) instead of
hand-listing family names, so a family added to the checker without
updating a consumer test fails loudly instead of staying green.
Shared by the schema/oracle agreement test (schema enum must equal
the dispatched union) and the skip-reason vocabulary test (producer
extraction must cover the same union).
"""
import ast
from pathlib import Path

CHECKER_PATH = Path(__file__).resolve().parents[2] / "scripts" / "check-capture-evidence.py"


def dispatched_families(checker_path=CHECKER_PATH):
    """Names of reason vocabularies `bounded_skip` loads: `*_REASONS`
    sets plus `*_BY_SUBJECT` reason maps, in first-load order."""
    tree = ast.parse(Path(checker_path).read_text(encoding="utf-8"))
    found = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "bounded_skip"
    ]
    assert len(found) == 1, "bounded_skip must exist exactly once"
    families = []
    for node in ast.walk(found[0]):
        if isinstance(node, ast.Name) and (
            node.id.endswith("_REASONS") or node.id.endswith("_BY_SUBJECT")
        ):
            if node.id not in families:
                families.append(node.id)
    assert families, "bounded_skip loads no reason families"
    return families


def dispatched_reason_union(checker_ns, checker_path=CHECKER_PATH):
    """Union of every reason `bounded_skip` can accept, resolved
    through the loaded checker namespace (`*_BY_SUBJECT` maps are
    flattened across subjects)."""
    union = set()
    for family in dispatched_families(checker_path):
        value = checker_ns[family]
        if isinstance(value, dict):
            for reasons in value.values():
                union |= set(reasons)
        else:
            union |= set(value)
    assert union, "dispatched reason union is empty"
    return union
