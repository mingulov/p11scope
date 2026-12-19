#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Validate the four owned NSS FIPS cells and publish only a closed receipt.

The actual driver judges counts, nesting and typed completeness. This gate
requires its successful exit and all four qualified rows; no raw details,
provider identities, paths, captures or command output cross this boundary.
"""

import argparse
import importlib.util
import json
import os
import re
import stat
import sys
from collections import Counter
from pathlib import Path

CELLS = ("fips-fc-single", "fips-c-single", "fips-internal-split", "fips-certutil")
OUTCOMES = {"qualified", "failed", "nonqualifying"}
OBSERVATION = {"vendor_interfaces", "skipped", "loader_discovery"}
ATTRIBUTION = {"discovery_conflicts", "semantic_unverified_slots"}
LOADER_TIMING = ("known_pre_relocation", "unproven", "none", "pause_protected",
                 "qualified_pre_constructor")
LOADER_GROUPS = {"strategies": ("dlopen_return", "unavailable", "debug_state_every_hit"),
                 "dlopen_timing": LOADER_TIMING, "initial_set_timing": LOADER_TIMING,
                 "initial_set_capture": ("none", "eligible", "pause_protected")}
MAX_REPORT = 16 * 1024 * 1024


def unique_object(items):
    value = {}
    for key, field in items:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = field
    return value


def read_bounded(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("not a regular file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file exceeds limit")
    return data.decode("utf-8")


def as_object(value):
    return value if isinstance(value, dict) else {}


def as_array(value):
    return value if isinstance(value, list) else []


def load_oracle():
    # Use the same typed completeness contract as the live driver. Never
    # print its free-form failure detail: it can include a capture path.
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("nss_fips_oracle",
        Path(__file__).with_name("fips_internal_checks.py"))
    oracle = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(oracle)
    return oracle, oracle.load_checker()


def project_enums(result, label, values, allowed):
    values = as_array(values)
    known = [value for value in values if isinstance(value, str) and value in allowed]
    result[label] = sorted(set(known))
    result[f"unrecognized_{label}"] = len(values) - len(known)


def counters(source, keys):
    source = as_object(source)
    return {key: source[key] for key in keys if type(source.get(key)) is int and 0 <= source[key] < 2**64}


def evidence_receipt(path, oracle, checker, softokn_path=None):
    try:
        report = json.loads(read_bounded(path, MAX_REPORT), object_pairs_hook=unique_object)
    except (OSError, ValueError, RecursionError):
        return None, False
    evidence = as_object(as_object(report).get("evidence"))
    gaps = as_object(evidence.get("gap_classes"))
    status = evidence.get("completeness")
    if status not in ("COMPLETE", "PARTIAL"):
        return None, False
    windows = [as_object(window).get("reason")
               for record in as_array(evidence.get("discovery"))
               for window in as_array(as_object(record).get("unobserved_windows"))]
    skips = as_array(evidence.get("skipped"))
    skip_reasons = Counter()
    unknown_skips = 0
    for item in skips:
        try:
            checker.bounded_skip(item)
        except (AssertionError, KeyError, TypeError, ValueError):
            unknown_skips += 1
            continue
        skip_reasons[item["reason"]] += 1
    loader = as_object(evidence.get("loader_discovery"))
    loader_counts = counters(loader, ("hits", "benign_hits", "state_read_failures"))
    for key, fields in LOADER_GROUPS.items():
        scoped = counters(loader.get(key), fields)
        if scoped:
            loader_counts[key] = scoped
    result = {"completeness": status, "loader": loader_counts,
              "skip_reasons": dict(skip_reasons), "unrecognized_skip_rows": unknown_skips,
              **counters(gaps, ("open_calls",))}
    project_enums(result, "observation_causes", as_object(gaps.get("observation")).get("causes"), OBSERVATION)
    project_enums(result, "attribution_causes", as_object(gaps.get("attribution")).get("causes"), ATTRIBUTION)
    project_enums(result, "window_reasons", windows, checker.ALLOWED_UNOBSERVED_REASONS)
    try:
        if softokn_path is None:
            exact, _detail = oracle.judge_nss_completeness(report)
        else:
            # This listing is the observed child stdout in the fresh owned
            # workspace, not a dry listing or the captured shell diagnostics.
            listing = read_bounded(path.with_suffix(".listing"), 16 * 1024)
            exact, _detail = oracle.judge_certutil(report, listing, softokn_path)
    except (OSError, AssertionError, AttributeError, KeyError, TypeError, ValueError, RecursionError):
        exact = False
    return result, exact


def inspect(out, harness_exit, meta, softokn_path):
    issues = set()
    accepted = {}
    oracle, checker = load_oracle()
    try:
        rows = read_bounded(out / "results.jsonl", 64 * 1024).splitlines()
    except (OSError, ValueError):
        rows = []
        issues.add("unreadable_results")
    for line in rows:
        try:
            row = json.loads(line, object_pairs_hook=unique_object)
        except (ValueError, RecursionError):
            issues.add("invalid_row")
            continue
        if (not isinstance(row, dict) or set(row) != {"cell", "pass", "qualification", "detail"}
                or type(row["pass"]) is not bool or not isinstance(row["detail"], str)):
            issues.add("invalid_row")
            continue
        cell = row["cell"]
        if cell not in CELLS:
            issues.add("unexpected_cell")
            continue
        if cell in accepted:
            issues.add("duplicate_cell")
            continue
        qualification = row["qualification"]
        if not isinstance(qualification, str) or qualification not in OUTCOMES:
            issues.add("invalid_qualification")
            continue
        if row["pass"] is not True or qualification != "qualified":
            issues.add("nonqualifying_cell")
        certutil = cell == "fips-certutil"
        projection, exact = evidence_receipt(out / "work" / f"{cell}.json", oracle, checker,
                                             softokn_path if certutil else None)
        passed = row["pass"]
        if passed is True and qualification == "qualified":
            if projection is None:
                issues.add("missing_evidence")
            elif not exact:
                issues.add("certutil_evidence_rejected" if certutil else "driver_evidence_rejected")
            if projection is None or not exact:
                passed, qualification = False, "failed"
        accepted[cell] = {"cell": cell, "pass": passed, "qualification": qualification,
                          "evidence": projection}
    if set(accepted) != set(CELLS):
        issues.add("missing_cells")
    if harness_exit != 0:
        issues.add("nonzero_harness_exit")
    checked = {}
    for label, value, pattern in meta:
        if not re.fullmatch(pattern, value):
            issues.add("invalid_metadata")
        else:
            checked[label] = value
    return {"schema": "p11scope-ci-fips/v1", "qualified": not issues,
            "harness_exit": harness_exit, "metadata": checked, "issues": sorted(issues),
            "cells": [accepted.get(cell, {"cell": cell, "qualification": "missing"})
                      for cell in CELLS]}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("out", type=Path)
    cli.add_argument("harness_exit", type=int, choices=range(256), metavar="HARNESS_EXIT")
    for field in ("source_sha", "observer_sha256", "discover_sha256", "host_kernel", "nss_version"):
        cli.add_argument(field)
    cli.add_argument("softokn_path", type=Path)
    args = cli.parse_args()
    meta = (
        ("source_sha", args.source_sha, r"[0-9a-f]{40}"),
        ("observer_sha256", args.observer_sha256, r"[0-9a-f]{64}"),
        ("discover_sha256", args.discover_sha256, r"[0-9a-f]{64}"),
        ("host_kernel", args.host_kernel, r"[A-Za-z0-9._+~-]{1,120}"),
        ("nss_version", args.nss_version, r"[A-Za-z0-9._:+~-]{1,120}"),
    )
    receipt = inspect(args.out, args.harness_exit, meta, args.softokn_path)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt["qualified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
