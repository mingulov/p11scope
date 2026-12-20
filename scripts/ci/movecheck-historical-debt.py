#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Validate a narrow, content-bound exception to the historical move proof."""

import hashlib
import json
import re
import sys
from pathlib import Path


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate baseline key: {key}")
        result[key] = value
    return result


def hex_string(value, length):
    return isinstance(value, str) and bool(re.fullmatch(rf"[a-f0-9]{{{length}}}", value))


def load_epoch(data, expected_pin, base, end):
    if digest(data) != expected_pin:
        raise ValueError("historical debt epoch pin differs")
    epoch = json.loads(data, object_pairs_hook=unique_object)
    if (set(epoch) != {"schema", "base", "end", "audit_jobs", "rows"} or epoch["schema"] != 1
            or (epoch["base"], epoch["end"]) != (base, end)
            or not epoch["audit_jobs"] or not all(type(j) is int and j > 0 for j in epoch["audit_jobs"])
            or not epoch["rows"]):
        raise ValueError("historical debt epoch identity or shape differs")
    rows = {}
    for row in epoch["rows"]:
        if (set(row) != {"parent", "commit", "state", "class", "evidence_sha256", "evidence_summary"}
                or not hex_string(row["parent"], 40) or not hex_string(row["commit"], 40)
                or row["commit"] in rows or row["parent"] == row["commit"]
                or not hex_string(row["evidence_sha256"], 64)
                or not isinstance(row["evidence_summary"], str) or not row["evidence_summary"]):
            raise ValueError("historical debt row is incomplete or duplicated")
        states = {
            "accepted-debt": {"unsupported-construct", "changed-with-violations"},
            "resolved": {"obsolete-working-row"},
        }
        if row["class"] not in states.get(row["state"], ()):
            raise ValueError("historical debt row state and class disagree")
        rows[row["commit"]] = row
    if list(rows) != sorted(rows):
        raise ValueError("historical debt rows must be sorted")
    return rows


def complete_report(data, base_label, commit, rc):
    if rc not in (0, 1) or not data.endswith(b"\n"):
        raise ValueError("missing complete movecheck report")
    lines = data.decode("utf-8").splitlines()
    if not lines or lines[0] != f"movecheck: {base_label}..{commit}":
        raise ValueError("movecheck report pair mismatch")
    pos = 1

    def section(name):
        nonlocal pos
        found = (re.fullmatch(re.escape(name) + r": (0|[1-9][0-9]*)", lines[pos])
                 if pos < len(lines) else None)
        if not found:
            raise ValueError(f"movecheck report lacks {name}")
        count = int(found[1])
        pos += 1
        if pos + count > len(lines) or not all(x.startswith("  ") for x in lines[pos:pos+count]):
            raise ValueError(f"movecheck {name} rows incomplete")
        pos += count
        return count

    if section("files") == 0:
        raise ValueError("Rust change has an empty file report")
    if pos >= len(lines) or not re.fullmatch(r"items: base [0-9]+ head [0-9]+", lines[pos]):
        raise ValueError("movecheck item census missing")
    pos += 1
    section("moved")
    section("allowed")
    section("renamed tests")
    while pos < len(lines) and lines[pos].startswith("pub(in) for "):
        pos += 1
    count = section("violations")
    verdict = "MOVE-ONLY" if rc == 0 else f"{count} VIOLATIONS"
    if (count == 0) != (rc == 0) or lines[pos:] != [f"verdict: {verdict}"]:
        raise ValueError("movecheck verdict incomplete or inconsistent")


def match(row, parent, commit, rc, evidence):
    if (row["parent"], row["commit"]) != (parent, commit):
        raise ValueError("historical debt Git pair differs")
    if row["state"] == "resolved":
        complete_report(evidence, f"{commit}^", commit, rc)
        if rc != 0:
            raise ValueError("resolved historical debt reappeared")
        return "resolved"
    expected_rc = 2 if row["class"] == "unsupported-construct" else 1
    if rc != expected_rc or digest(evidence) != row["evidence_sha256"]:
        raise ValueError("historical debt exit/evidence changed; audit it, do not extend the baseline")
    if rc == 1:
        complete_report(evidence, f"{commit}^", commit, rc)
    elif evidence != (row["evidence_summary"] + "\n").encode() or not evidence.startswith(
            b"movecheck: error: unsupported construct "):
        raise ValueError("historical refusal evidence is not complete and typed")
    return "accepted-debt"


def finish(rows, records):
    seen = {}
    for commit, state in records:
        if commit in seen:
            raise ValueError("duplicate historical debt execution row")
        seen[commit] = state
    if seen != {commit: row["state"] for commit, row in rows.items()}:
        raise ValueError("historical debt execution is missing, skipped, or changed")


def checked_snapshot(data, pin, lane, rows, tool_tree, rust, refusals, nonmoves):
    if digest(data) != pin:
        raise ValueError("the audited historical snapshot does not match its pin")
    snapshot = json.loads(data, object_pairs_hook=unique_object)
    if set(snapshot) != {"schema", "tool_tree", "release_rust", "working_refusals_sha256",
                         "working_nonmoves_sha256", "results"} or snapshot["schema"] != 1:
        raise ValueError("invalid audited historical snapshot")
    if (snapshot["tool_tree"], snapshot["release_rust"], snapshot["working_refusals_sha256"],
            snapshot["working_nonmoves_sha256"]) != (tool_tree, rust, refusals, nonmoves):
        return False
    results = snapshot["results"]
    states = {"no-rust", "allowlisted-refusal", "historical-nonmove", "verified", "accepted-debt", "resolved"}
    if (list(results) != lane or not all(state in states for state in results.values())
            or {k: v for k, v in results.items() if v in {"accepted-debt", "resolved"}}
               != {k: v["state"] for k, v in rows.items()}):
        raise ValueError("historical snapshot does not contain the exact ordered census")
    return True


def main(argv):
    action = argv[1]
    if action == "complete":
        parent_label, commit, status, evidence_path = argv[2:]
        complete_report(Path(evidence_path).read_bytes(), parent_label, commit, int(status))
        return
    filename, pin, base, end, *args = argv[2:]
    rows = load_epoch(Path(filename).read_bytes(), pin, base, end)
    if action == "pairs":
        if args:
            raise ValueError("pairs takes no execution arguments")
        for commit, row in rows.items():
            print(commit + "\t" + row["parent"] + "\t" + row["state"])
    elif action == "match":
        parent, commit, status, evidence_path = args
        print(match(rows[commit], parent, commit, int(status), Path(evidence_path).read_bytes()))
    elif action == "snapshot":
        path, snapshot_pin, lane, tool_tree, rust, refusals, nonmoves = args
        if not checked_snapshot(Path(path).read_bytes(), snapshot_pin,
                                Path(lane).read_text(encoding="utf-8").splitlines(),
                                rows, tool_tree, rust, refusals, nonmoves):
            return 3
        for commit, row in rows.items():
            print(f"{commit} {row['state']} (independent frozen audit; no fresh proof claimed)")
        print("historical movecheck debt: exact 186-pair audit receipt reused")
    elif action == "finish":
        (report,) = args
        report_data = Path(report).read_text(encoding="utf-8")
        if not report_data.endswith("\n"):
            raise ValueError("historical debt execution list is truncated")
        finish(rows, (line.split("\t") for line in report_data.splitlines()))
    else:
        raise ValueError("unknown historical debt action")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (ValueError, KeyError, TypeError, IndexError, OSError) as exc:
        sys.exit(f"historical movecheck debt: {exc}")
