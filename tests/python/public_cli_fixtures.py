#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""What the two public CLI oracle suites share: the fake report's names and
counters, the producer's own words read from its source, and the shape of a
report that discloses lost observation."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources  # noqa: E402

NAMES = ("C_GenerateRandom", "C_DigestInit", "C_Digest",
         "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal")
OWNED = {"dev": [8, 1], "ino": 71, "sha256": "a" * 64}
FOREIGN = {"dev": [8, 1], "ino": 72, "sha256": "b" * 64}
LOSS_COUNTERS = ("start_insert_failures", "unmatched_returns", "rv_update_failures",
                 "cgroup_scope_failures", "abi_refusals", "malformed_records",
                 "discovery_ring_loss", "discovery_state_failures", "discovery_read_failures",
                 "discovery_truncated", "task_uprobe_link_losses",
                 # Live counting cover retired mid-capture (mirrors
                 # check-capture-evidence.py COUNTERS; forces PARTIAL).
                 "coverage_retired_slots",
                 # Same-provider calls counted without nesting checks
                 # (mirrors check-capture-evidence.py COUNTERS; forces
                 # PARTIAL).
                 "nest_untracked")
VERDICT_COUNTERS = (
    "semantic_capture_failures", "unregistered_mechanisms", "template_tail_failures",
    "process_tracking_fallbacks", "process_tracking_failures", "process_tracking_evictions",
    "state_reconciliations", "session_cancel_ambiguities", "session_cancel_unknown_flags",
    "operation_state_imports", "auth_state_ambiguities", "async_target_failures", "async_orphans",
    "async_duplicates", "async_evictions", "fork_state_ambiguities", "semantic_state_drops",
    "mechanism_id_overflow",
    "semantic_history_drops", "pending_at_end", "orphan_ops", "unmatched_closes",
    "shape_decode_failures", "shape_decode_total_failures", "discovery_conflicts",
    "discovery_uncorroborated", "module_ambiguous", "semantic_unverified_slots",
    "module_unresolved_slots", "unprotected_live_windows", "pause_partial", "pause_unavailable",
    "unpublished_mechanisms", "vendor_interfaces",
    # Same-object nested entries folded once at their outer call
    # (informational, not a COUNTER; never forces PARTIAL).
    "nest_suppressed")
# v0.7.2 metrics disclosure: only selection state stays profile-only;
# the gap, member-stop, rebuild and learned counts ride both lanes.
# A capture that read every program it saw.
NO_UNSEEN_PROGRAMS = {
    "ended_unread": 0, "ended_unread_pids": [], "alive_at_end": 0,
    "alive_at_end_pids": [], "not_tracked": 0}
PROFILE_ONLY_FIELDS = ("interface_selection", "attach_mechanisms")
PROFILE_FIELDS = PROFILE_ONLY_FIELDS + (
    "unseen_programs", "pid_descendant_gaps", "multi_rebuild_gaps",
    "pid_descendant_gaps_admitted",
    "member_stop_attached", "member_stop_unattached",
    "learned_staged_files", "learned_event_loss",
    "learned_cap_skipped", "learned_proof_gaps")
# The engine's live stale-deferral mark (src/discovery/engine.rs
# `queue_retirement_within`): filed when the retained pin re-reads
# Current or unprovable — the process is still live — while the view
# stays retained for the next pass.
LIVE_DEFERRAL_INTERNAL_REASON = (
    "a stale generation report was contradicted or unprovable on pin "
    "recheck; retirement deferred")

# Skipped rows the producer files, as the tests feed them to the oracle.
UNAVAILABLE_ROW = {"name": "discovery subject", "reason": "discovery unavailable"}
MIDFLIGHT_ROW = {"name": "discovery subject", "reason": "process exited mid-flight"}
RETIRED_ROW = {
    "name": "counting coverage",
    "reason": "counting probes were retired mid-capture; "
              "calls in the retire window were not observed"}
LEARNED_ROW = {
    "name": "learned provider file",
    "reason": "a provider file was learned after its first use; "
              "its earlier calls were not observed"}


def provider_pin():
    return dict(OWNED,
                file_identity={"dev": [0, 38], "ino": 71, "size": 8192,
                               "mtime_ns": 123, "ctime_ns": 456},
                mapping={"dev": [8, 1], "ino": 71, "file_offset": 0,
                         "length": 4096, "permissions": "r--p"})


def mt_rv_key(rv):
    return "0x%016x" % rv


def producer_render_source():
    return splitsources.read("src/render.rs") + splitsources.read("src/report_reasons.rs")


def producer_const(name):
    """The exact string value of a `const NAME: &str = "..."` in render.rs."""
    match = re.search(
        r'const %s: &str =\s*\n?\s*"((?:[^"\\]|\\.)*)"' % re.escape(name),
        producer_render_source(),
    )
    assert match is not None, f"producer constant {name} missing from render.rs"
    return match.group(1).replace('\\"', '"').replace("\\\\", "\\")


def producer_exit_row():
    """The public exit row as the producer defines it today.

    Built from the render.rs constants, never a pasted copy, so the
    rejection twins below always judge the row the producer emits.
    """
    return {"name": producer_const("DISCOVERY_SUBJECT"),
            "reason": producer_const("MID_FLIGHT_REASON")}


def assert_live_deferral_still_folds():
    """Prove the live stale-deferral mark still folds to the exit row.

    Fails loudly (never vacuously green) if the producer stops
    filing the live mark or stops folding it: either change revisits
    these twins, since the rejection below exists only because the
    fold is ambiguous. The behavioral pin is
    render::mid_flight_generation_pairs_project_to_one_public_reason.
    """
    engine = splitsources.read("src/discovery/engine.rs")
    assert LIVE_DEFERRAL_INTERNAL_REASON in engine, \
        "producer stopped filing the live stale-deferral mark"
    fold = producer_render_source().split("fn is_mid_flight_pair", 1)[1].split("\n}", 1)[0]
    assert LIVE_DEFERRAL_INTERNAL_REASON in fold, \
        "producer stopped folding the live deferral to the exit row"


def disclose(report, *rows, causes=("skipped",), **counts):
    """Turn a report into one that admits lost observation: a PARTIAL verdict
    with these skipped rows, these causes and these evidence counters."""
    evidence = report["evidence"]
    evidence["skipped"] = [dict(row) for row in rows]
    evidence["gap_classes"]["observation"] = {
        "status": "lossy", "causes": list(causes)}
    evidence.update(counts, completeness="PARTIAL", verdict_detail="concrete_gap")
