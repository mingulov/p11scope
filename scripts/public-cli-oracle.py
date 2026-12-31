#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Judge public-command evidence against independent fixture targets/counts.

TARGET records bind actual mapped device/inode and function file offsets.
The receipt supplies independently hashed and mapped provider identity before/after, launch
identity, readiness, and process exits. Counts remain provider totals; this
checker never claims system-wide per-caller attribution.
"""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
# The scripts directory can be an integrity-checked stage: no __pycache__.
sys.dont_write_bytecode = True
from oracle_common import (  # noqa: E402
    EvidenceError,
    require,
    integer,
    parse,
    read,
    identity,
    provider_pin,
    ownership,
)
import report_reasons  # noqa: E402

NAMES = ("C_GenerateRandom", "C_DigestInit", "C_Digest",
         "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal")
# Multi-threaded same-provider exact cells: N threads in one process (and, for
# mt-system, several processes) call the same provider concurrently; the
# fixture ledger carries per-function return maps (ledger v2), so every
# count, error and CKR total is asserted exactly.
MT_NAMES = ("C_GenerateRandom", "C_DigestInit", "C_DigestUpdate", "C_DigestFinal",
            "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal", "C_GetSessionInfo")
# The multi-process system workload in each capture mode (v0.7.2
# retire-window lane, audits F1/G1): the forked children exit
# mid-capture, so a zero-mapper retire would show in every mode. The
# twins inherit every mt-system ruling; they differ only in mode.
MT_SYSTEM_CELLS = {"mt-system", "mt-system-metrics", "mt-system-trace"}
# Fix4 (controller ruling, final shape): the strict system-scope
# metrics-lane cells plus mt-system-metrics assert only what is
# provable for the row-only single-gap shape: the run reads PARTIAL
# (never COMPLETE), the workload ledger counts stay exact, the gap
# carries the product-emitted typed row, and no gap is admitted (an
# admitted member could be the workload itself). No 'ambient' label:
# on --system every process is in scope, so an unidentified exit is
# possible real loss, honestly PARTIAL. metrics-cgroup has its own
# exact arm (KI-38 pin): its gap IS the admitted fork child of the
# workload, asserted with exact equality on typed records (see
# ok_cgroup_fork in judge).
PARTIAL_EXACT_SYSTEM_METRICS_CELLS = {"counter-counts-system",
                                      "counter-timestamps-system",
                                      "counter-latency-system",
                                      "select-endpoint-system",
                                      "mt-system-metrics"}
# KI-47 (owner decision 2026-12-04): the --system ambient-burst shape on the
# counter/select system cells. A burst of short-lived processes started by
# other programs during the capture reads PARTIAL with exact owned counts.
# The oracle reports the exact shape as KNOWN-FAILING (KI-47), never PASS;
# any other shape stays FAIL. Only these four public-cli host cells qualify.
KI47_CELLS = {"counter-counts-system", "counter-timestamps-system",
              "counter-latency-system", "select-endpoint-system"}
KI47_BRANCH = "ambient_burst_exact_counts"
# Rocky F1 carve-out (controller ruling fix1): the typed branch of the
# known-gap record the oracle files for the exact fanotify-unavailable
# shape on the rocky leg. The record is minted only under
# --allow-rocky-f1-gap after every later check passes; any other
# shape, or the shape without the flag, fails at the gap gate.
ROCKY_F1_BRANCH = "rocky_f1_known_gap"
MT_CELLS = {"mt-metrics", "mt-errors", "mt-shared", "mt-churn", "mt-trace", "mt-system",
            "mt-system-metrics", "mt-system-trace",
            "counter-latency-mt"}
# Live per-cell session shape from qualify-public-cli.sh: the sessions-mode
# cells open one session per thread, mt-shared runs 32 threads on one shared
# session, mt-churn runs two 32-thread generations, mt-system runs 4
# processes x 8 sessions-mode threads.
MT_SCAFFOLD_OPENS = {"mt-metrics": 8, "mt-errors": 8, "mt-shared": 1, "mt-churn": 64,
                     "mt-trace": 8, "counter-latency-mt": 8, "mt-system": 32,
                     "mt-system-metrics": 32, "mt-system-trace": 32}
COUNT_CELLS = {"profile-pid", "metrics-pid", "mt-exact", "system",
               "names-pid", "verdict-pid",
               "run-short", "run-cover", "run-ia32", "sigint",
               "profile-cgroup", "metrics-cgroup",
               "counter-counts-pid", "counter-timestamps-pid", "counter-latency-pid",
               "counter-counts-system", "counter-timestamps-system", "counter-latency-system",
               "select-endpoint-pid", "select-endpoint-system",
               "profile-pid-ia32",
               "mt-metrics", "mt-errors", "mt-shared", "mt-churn", "mt-system",
               "mt-system-metrics",
               "counter-latency-mt"}
SMOKE_CELLS = {"trace-pid", "trace-cgroup", "mt-trace", "mt-system-trace"}
RUN_CELLS = {"run-short", "run-cover", "run-ia32"}
COUNTER_MODES = {
    "counter-counts-pid": "counts", "counter-timestamps-pid": "timestamps",
    "counter-latency-pid": "latency",
    "counter-counts-system": "counts", "counter-timestamps-system": "timestamps",
    "counter-latency-system": "latency",
    "select-endpoint-pid": "counts", "select-endpoint-system": "counts",
    "counter-latency-mt": "latency",
}
CELL_SCOPES = {
    "system": "system", "mt-system": "system",
    "mt-system-metrics": "system", "mt-system-trace": "system",
    "counter-counts-system": "system", "counter-timestamps-system": "system",
    "counter-latency-system": "system", "select-endpoint-system": "system",
    "profile-cgroup": "cgroup", "metrics-cgroup": "cgroup", "trace-cgroup": "cgroup",
    # Run-tree (v0.7.0): owned runs follow the command's child
    # processes in a dedicated cgroup; sigint still attaches by PID.
    "run-short": "cgroup", "run-cover": "cgroup", "run-ia32": "cgroup",
}
METRICS_CELLS = {"metrics-pid", "metrics-cgroup",
                 "counter-counts-pid", "counter-timestamps-pid", "counter-latency-pid",
                 "counter-counts-system", "counter-timestamps-system", "counter-latency-system",
                 "select-endpoint-pid", "select-endpoint-system",
                 "mt-metrics", "counter-latency-mt", "mt-system-metrics"}
LOSS_COUNTERS = ("event_loss", "in_flight_at_end", "start_insert_failures", "unmatched_returns",
                 "rv_update_failures", "cgroup_scope_failures", "abi_refusals", "malformed_records",
                 "discovery_ring_loss", "discovery_state_failures", "discovery_read_failures",
                 "discovery_truncated", "task_uprobe_link_losses")
# Ruling U1 (controller): the one discovery-skip pair the mt-system cell may
# disclose as runner noise alongside pid_descendant_gaps. The render layer
# projects every internal discovery partial that is not a named limit to
# this generic redacted pair; any other skip (entry loss, another
# discovery reason) is a different family and still fails.
# Report sentences come from the generated file by canonical name.
NULL_POINTER_REASON = report_reasons.text("NULL_POINTER_REASON")
DISCLOSABLE_DISCOVERY_SKIP = {
    "name": "discovery subject",
    "reason": report_reasons.text("DISCOVERY_UNAVAILABLE"),
}
# Metrics name one of those partials: another program of the machine got a
# function list whose getter hook did not see it.
LIST_NOT_SEEN_SKIP = {
    "name": "discovery subject",
    "reason": report_reasons.text("LIST_NOT_SEEN_REASON"),
}


# What programs of the machine did after the last look at them: they ended, or
# loaded a library. The programs under test were looked at before their calls,
# and their counts are still compared exactly.
LATE_PROGRAM_REASONS = {
    "programs that ended, libraries loaded last may be missing":
        report_reasons.text("LAST_LOOK_ENDED_REASON"),
    "libraries loaded after the last look":
        report_reasons.text("LAST_LOOK_LOADED_REASON"),
}


def is_disclosable(skip, mode):
    return skip == DISCLOSABLE_DISCOVERY_SKIP or (
        mode == "metrics" and skip == LIST_NOT_SEEN_SKIP)


def is_one_disclosable(skips, mode):
    return isinstance(skips, list) and len(skips) == 1 and is_disclosable(skips[0], mode)


def is_late_program(skip):
    return (isinstance(skip, dict) and set(skip) == {"name", "programs", "reason"}
            and type(skip["programs"]) is int and skip["programs"] > 0
            and type(skip["name"]) is str
            and LATE_PROGRAM_REASONS.get(skip["name"]) == skip["reason"])


def split_late_programs(skips, scope):
    """The late-program rows of a `--system` report, and all other rows. Every
    other scope holds only programs of the test: there such a row stays among
    the others and fails, and so does a second row of one kind."""
    if not isinstance(skips, list) or scope != "system":
        return [], skips
    late = [skip for skip in skips if is_late_program(skip)]
    if len({skip["name"] for skip in late}) != len(late):
        return [], skips
    return late, [skip for skip in skips if not is_late_program(skip)]


# Exit-ambient row: the render layer folds every mid-flight
# generation pair to this finite reason (never dropped, never a pid).
# The fold is ambiguous — it also projects the engine's live
# stale-deferral mark, filed for a still-live process — so an exit
# excuse requires proof the process actually exited, which no public
# row carries. The oracle therefore never qualifies this row: any
# report containing it fails closed at the gap gate, in every mode.
# Kept as a named constant so the vocabulary pin
# (test_skip_reason_vocabulary.py) keeps it tied to the producer.
EXIT_MID_FLIGHT_SKIP = {
    "name": "discovery subject",
    "reason": report_reasons.text("MID_FLIGHT_REASON"),
}
# Learned first-use fixed row (v0.8.0): a provider file the fanotify
# drain staged after its first use. The staged-file count rides in
# evidence.learned_staged_files, the loss in
# evidence.learned_event_loss, the cap excess in
# evidence.learned_cap_skipped, never in the reason.
LEARNED_FIRST_USE_SKIP = {
    "name": "learned provider file",
    "reason": report_reasons.text("LEARNED_FIRST_RUN_REASON"),
}
# The second row of a file learned late: its function table was read late
# or not at all. A program of the machine that is gone before the table is
# read files it beside the first-use row (hosted runner, 2026-12-24).
LEARNED_TABLE_LATE_SKIP = {
    "name": "learned provider file",
    "reason": report_reasons.text("LEARNED_TABLE_LATE_REASON"),
}
# A provider file of the machine that p11scope could not examine, as one that
# is written or removed at that moment (hosted runner, 2026-12-28).
LEARNED_REFUSED_SKIP = {
    "name": "learned provider file",
    "reason": report_reasons.text("LEARNED_PROOF_REFUSED_REASON"),
}
# Learned unavailable fixed row (F1): file learning was unavailable
# for the capture (the Rocky 5.14 vendor kernel lacks
# FAN_REPORT_PIDFD), so short-lived first loads of new provider
# files were not learned. Pinned to render::LEARNED_SKIP_SUBJECT and
# render::LEARNED_UNAVAILABLE_REASON by test_public_cli_oracle.py; the rocky-f1 shape accepts exactly
# this row, never another learned reason.
LEARNED_UNAVAILABLE_SKIP = {
    "name": "learned provider file",
    "reason": report_reasons.text("LEARNED_UNAVAILABLE_REASON"),
}
# Metrics short-lived scope row (v0.7.2 disclosure): a metrics-lane
# capture that lost short-lived processes files this one fixed row.
# The gap count rides in evidence.pid_descendant_gaps, never in the
# reason. The vocabulary pin (test_skip_reason_vocabulary.py) keeps
# the pair tied to the producer constants.
METRICS_SHORT_LIVED_SKIP = {
    "name": "metrics short-lived scope",
    "reason": report_reasons.text("METRICS_SHORT_LIVED_REASON"),
}

# Reason decisions by canonical name (the class test reads these):
# every filed reason is either accepted or refused here, per mode.
# A reason in neither list fails the class test; add it where it
# belongs. Keep these literal: no comprehensions, no derivation.
ORACLE_METRICS_ACCEPT_NAMES = (
    "DISCOVERY_UNAVAILABLE",
    "LIST_NOT_SEEN_REASON",
    "METRICS_SHORT_LIVED_REASON",
    "NULL_POINTER_REASON",
    "LEARNED_UNAVAILABLE_REASON",
    "LEARNED_FIRST_RUN_REASON",
    "LEARNED_TABLE_LATE_REASON",
    "LEARNED_PROOF_REFUSED_REASON",
    "LAST_LOOK_ENDED_REASON",
    "LAST_LOOK_LOADED_REASON",
)
ORACLE_METRICS_REFUSE_NAMES = (
    "ENTRY_UNAVAILABLE",
    "TABLE_UNAVAILABLE",
    "SHARED_OVERLAY_UNCERTAINTY",
    "SAME_FILE_FOUND_LATE",
    "FILE_NOT_PROVEN",
    "FILE_OTHER_FILE",
    "FILE_THIRD_FILE",
    "FILE_FORGED",
    "FILE_OPEN_FOR_WRITING",
    "FILE_STILL_CHANGING",
    "PHYSICAL_IDENTITY_AMBIGUITY",
    "STATIC_GAP_INCOMPLETE",
    "STATIC_GAP_RECOVERED",
    "PROCESS_VIEW_CAPACITY_EXHAUSTED",
    "DEEP_SCAN_SELECTION_CAPPED",
    "LOADER_CONTEXT_CAPACITY_EXHAUSTED",
    "LOADER_SCAN_LEDGER_EXCEEDED",
    "LOADER_ARM_LEDGER_FULL",
    "DISCOVERY_WORK_CEILING_DEFERRED",
    "TICK_QUANTUM_DEFERRED",
    "ADMISSION_WINDOW_PENDING",
    "MANIFEST_OBJECT_UNAVAILABLE",
    "PREARM_OBJECT_UNAVAILABLE",
    "DISCOVERY_TRANSPORT_UNAVAILABLE",
    "MID_FLIGHT_REASON",
    "EXIT_RESCAN_PUBLIC_REASON",
    "EXIT_RESCAN_UNPROVEN_PUBLIC_REASON",
    "SCAN_BUDGET_REASON",
    "LOADER_CONTEXT_REASON",
    "MAPPINGS_KEPT_CHANGING",
    "LOADER_HOOK_UNSET_REASON",
    "LOADER_ON_OVERLAY_REASON",
    "COVERAGE_RETIRED_REASON",
    "REWRITTEN_FILE_REASON",
    "REWRITTEN_FILE_PAUSE_REASON",
    "REWRITTEN_FILE_LEFT_REASON",
    "UNREAD_FILE_REASON",
    "SECOND_COPY_REASON",
    "STOPPED_BEFORE_ATTACH_REASON",
    "LAST_LOOK_UNCHECKED_REASON",
)
ORACLE_PROFILE_MODE_ACCEPT_NAMES = (
    "DISCOVERY_UNAVAILABLE",
    "NULL_POINTER_REASON",
    "LEARNED_UNAVAILABLE_REASON",
    "LEARNED_FIRST_RUN_REASON",
    "LEARNED_TABLE_LATE_REASON",
    "LEARNED_PROOF_REFUSED_REASON",
    "LAST_LOOK_ENDED_REASON",
    "LAST_LOOK_LOADED_REASON",
)
ORACLE_PROFILE_MODE_REFUSE_NAMES = (
    "ENTRY_UNAVAILABLE",
    "TABLE_UNAVAILABLE",
    "SHARED_OVERLAY_UNCERTAINTY",
    "SAME_FILE_FOUND_LATE",
    "FILE_NOT_PROVEN",
    "FILE_OTHER_FILE",
    "FILE_THIRD_FILE",
    "FILE_FORGED",
    "FILE_OPEN_FOR_WRITING",
    "FILE_STILL_CHANGING",
    "PHYSICAL_IDENTITY_AMBIGUITY",
    "STATIC_GAP_INCOMPLETE",
    "STATIC_GAP_RECOVERED",
    "PROCESS_VIEW_CAPACITY_EXHAUSTED",
    "DEEP_SCAN_SELECTION_CAPPED",
    "LOADER_CONTEXT_CAPACITY_EXHAUSTED",
    "LOADER_CONTEXT_CHILD_RESERVE",
    "LOADER_SCAN_LEDGER_EXCEEDED",
    "LOADER_ARM_LEDGER_FULL",
    "DISCOVERY_WORK_CEILING_DEFERRED",
    "TICK_QUANTUM_DEFERRED",
    "ADMISSION_WINDOW_PENDING",
    "MANIFEST_OBJECT_UNAVAILABLE",
    "PREARM_OBJECT_UNAVAILABLE",
    "DISCOVERY_TRANSPORT_UNAVAILABLE",
    "MID_FLIGHT_REASON",
    "EXIT_RESCAN_PUBLIC_REASON",
    "EXIT_RESCAN_UNPROVEN_PUBLIC_REASON",
    "SCAN_BUDGET_REASON",
    "LOADER_CONTEXT_REASON",
    "MAPPINGS_KEPT_CHANGING",
    "LOADER_HOOK_UNSET_REASON",
    "LOADER_ON_OVERLAY_REASON",
    "RUN_TREE_SURVIVORS",
    "RUN_TREE_DEGRADED",
    "RUN_TREE_MEMBERSHIP_UNKNOWN",
    "LEARNED_OVERFLOW_REASON",
    "LEARNED_CAP_REASON",
    "LEARNED_TABLE_CAP_REASON",
    "LEARNED_TABLE_UNBOUND_REASON",
    "LEARNED_TABLE_FILE_ONLY_REASON",
    "LEARNED_TABLE_SEARCH_ENDED_REASON",
    "LEARNED_TABLE_TOO_MANY_REASON",
    "LEARNED_TABLE_CUT_SHORT_REASON",
    "LEARNED_REPLACED_DELETED_REASON",
    "LEARNED_UNNAMED_FILE_REASON",
    "LEARNED_DISABLED_REASON",
    "LEARNED_MOUNT_NAMESPACE_REASON",
    "LEARNED_UNMARKED_REASON",
    "LEARNED_UNJOINED_REASON",
    "LEARNED_NOTE_AMBIGUOUS_REASON",
    "LEARNED_NOTE_UNPINNED_REASON",
    "LEARNED_PROOF_PAST_RETENTION_REASON",
    "LEARNED_PROOF_SCATTERED_REASON",
    "LEARNED_PROOF_WITNESS_REASON",
    "LEARNED_PROOF_BUDGET_REASON",
    "COVERAGE_RETIRED_REASON",
    "REWRITTEN_FILE_REASON",
    "REWRITTEN_FILE_PAUSE_REASON",
    "REWRITTEN_FILE_LEFT_REASON",
    "UNREAD_FILE_REASON",
    "SECOND_COPY_REASON",
    "PAUSE_ARM_FAILED_REASON",
    "PAUSE_RELEASE_UNPROVEN_REASON",
    "PAUSE_STOP_DOUBT_SEEN_REASON",
    "PAUSE_STOP_DOUBT_UNREAD_REASON",
    "PAUSE_STOP_DOUBT_HOOKS_REASON",
    "PAUSE_STOP_DOUBT_REMOVAL_REASON",
    "PAUSE_STOP_DOUBT_KEY_REASON",
    "PAUSE_STOP_DOUBT_ARM_REASON",
    "MEMBER_STOP_UNAVAILABLE_REASON",
    "HANDOFF_REASON_STEP_PROFILE",
    "HANDOFF_REASON_STEP_TRACE",
    "HANDOFF_REASON_IDENTITY",
    "HANDOFF_REASON_TAIL_RETIRE",
    "HANDOFF_REASON_TAIL_CANCELLED",
    "HANDOFF_REASON_TAIL_DEADLINE",
    "HANDOFF_REASON_TAIL_DRAIN",
    "HANDOFF_REASON_EVENTS_DRAIN",
    "HANDOFF_REASON_EVENTS_OPEN",
    "HANDOFF_REASON_COUNTER",
    "HANDOFF_REASON_RING_LOSS",
    "HANDOFF_REASON_KERNEL",
    "STOPPED_BEFORE_ATTACH_REASON",
    "LAST_LOOK_UNCHECKED_REASON",
)
# Ambient-burst lane: the harness census schema consumed by the burst arm.
CENSUS_SCHEMA = "p11scope/system-cell-census/v1"
# Census pid ceiling shared by every pid check on the multi-skip path:
# the producer names a pid only when 0 < pid <= 1 << 30
# (system-cell-census.py live_pids); a row outside that range names no
# process this harness census could observe.
CENSUS_PID_MAX = 1 << 30
# Census row kinds the parser accepts.
CENSUS_ROW_KINDS = frozenset({
    "header", "baseline", "birth", "ephemeral", "exit", "marker",
    "trailer", "observer", "harness",
})


# ONE domain table for every census row field the multi-skip parser
# reads: (kind, field) -> (spec, fact). Specs: ("range", lo, hi) for
# type-is-int within [lo, hi]; ("enum", members) for membership;
# ("nullor_range", lo, hi) for a present key with None or in-range
# value; ("cond", lo, hi) for process-id fields whose zero is allowed
# only on pid 1 or a kernel thread (the only zero cases the producer
# emits: init carries ppid/pgrp/session 0, kthreads carry pgrp/session
# 0; verified across the evidence corpus). fact is the allowlist fact
# a violation refuses with ("b" exactly for process-id fields, "a"
# otherwise). The parser validates every field through census_field_ok
# only; structural rules (cardinality, order, binding, uniqueness)
# stay in code. Extra object keys are ignored: unread keys cannot
# inflate the bound.
CENSUS_FIELD_DOMAINS = {
    ("*", "type"): (("enum", CENSUS_ROW_KINDS), "a"),
    ("header", "schema"): (("enum", frozenset({CENSUS_SCHEMA})), "a"),
    ("header", "workload_pid"): (("range", 1, CENSUS_PID_MAX), "b"),
    ("header", "poll_ms"): (("range", 1, 1000), "a"),
    ("header", "census_start_mono_ns"): (("range", 0, 2**64 - 1), "a"),
    ("baseline", "pid"): (("range", 1, CENSUS_PID_MAX), "b"),
    ("baseline", "ppid"): (("cond", 0, CENSUS_PID_MAX), "b"),
    ("baseline", "pgrp"): (("cond", 0, CENSUS_PID_MAX), "b"),
    ("baseline", "session"): (("cond", 0, CENSUS_PID_MAX), "b"),
    ("baseline", "flags"): (("range", 0, 2**64 - 1), "a"),
    ("baseline", "starttime"): (("range", 0, 2**64 - 1), "a"),
    ("birth", "pid"): (("range", 1, CENSUS_PID_MAX), "b"),
    ("birth", "ppid"): (("cond", 0, CENSUS_PID_MAX), "b"),
    ("birth", "pgrp"): (("cond", 0, CENSUS_PID_MAX), "b"),
    ("birth", "session"): (("cond", 0, CENSUS_PID_MAX), "b"),
    ("birth", "flags"): (("range", 0, 2**64 - 1), "a"),
    ("birth", "starttime"): (("range", 0, 2**64 - 1), "a"),
    ("birth", "seen_mono_ns"): (("range", 0, 2**64 - 1), "a"),
    ("ephemeral", "pid"): (("range", 1, CENSUS_PID_MAX), "b"),
    ("ephemeral", "seen_mono_ns"): (("range", 0, 2**64 - 1), "a"),
    ("exit", "pid"): (("range", 1, CENSUS_PID_MAX), "b"),
    ("exit", "starttime"): (("range", 0, 2**64 - 1), "a"),
    ("exit", "birth_seen_mono_ns"): (("nullor_range", 0, 2**64 - 1), "a"),
    ("exit", "exit_seen_mono_ns"): (("range", 0, 2**64 - 1), "a"),
    ("marker", "name"): (("enum", frozenset({"capturing", "settled"})), "a"),
    ("marker", "seen_mono_ns"): (("range", 0, 2**64 - 1), "a"),
    ("trailer", "census_stop_mono_ns"): (("range", 0, 2**64 - 1), "a"),
    ("observer", "pid"): (("range", 1, CENSUS_PID_MAX), "b"),
    ("harness", "pid"): (("range", 1, CENSUS_PID_MAX), "b"),
}
# PF_KTHREAD, from linux/sched.h: census exits carrying it are kernel
# threads, which the product skips from the gap ledger once proven, so
# they can never join a gap as ambient.
PF_KTHREAD = 0x00200000
# Keep verdict policy in the existing canonical reader; it recomputes classes
# from published counters rather than trusting a report's claimed statuses.
VERDICT = runpy.run_path(str(Path(__file__).with_name("check-capture-evidence.py")))
# Trace loss identity lives in the system-scope measurer; reuse it so the two
# oracles cannot drift (gap §3 item 11).
TRACE = runpy.run_path(str(Path(__file__).with_name("system-scope-measure.py")))


class Nonqualifying(Exception):
    pass


class KnownFailing(Exception):
    def __init__(self, signature, detail):
        super().__init__(detail)
        self.signature = dict(signature)
        self.detail = detail


def terminal(evidence, *, profile):
    # The schema/cell selects policy. Field omission cannot turn a profile
    # into the canonical reader's metrics lane, which stays blind to
    # selection state only (v0.7.2: it gates on descendant gaps).
    profile_fields = VERDICT["PROFILE_V3_FIELDS"]
    if profile:
        require(profile_fields <= set(evidence), "missing required profile verdict authority")
        selection = evidence["interface_selection"]
        VERDICT["exact_keys"](selection, VERDICT["SELECTION_KEYS"], "interface_selection")
        require(type(selection["selection_truncated"]) is bool, "invalid selection truncation authority")
        for key in ("providers", "standard_exports", "inventory_surfaces", "tuples"):
            require(isinstance(selection[key], list), "invalid selection authority list: " + key)
        for row in selection["providers"]:
            require(isinstance(row, dict) and row.get("coverage") in VERDICT["SELECTION_COVERAGE"],
                    "invalid selection provider coverage")
        for row in selection["standard_exports"]:
            require(isinstance(row, dict) and row.get("status") in VERDICT["STANDARD_EXPORT_STATUS"],
                    "invalid selection export authority")
        for row in selection["tuples"]:
            require(isinstance(row, dict) and {"rv", "authority", "inventory_matches", "result"} <= set(row) and
                    integer(row.get("rv")) and
                    row.get("authority") in VERDICT["SELECTION_AUTHORITIES"] and
                    isinstance(row.get("inventory_matches"), list) and
                    (row.get("result") is None or isinstance(row["result"], dict)),
                    "invalid selection tuple verdict authority")
        for key in ("pid_descendant_gaps", "multi_rebuild_gaps"):
            VERDICT["uint"](evidence[key], VERDICT["U64_MAX"], key)
    else:
        # v0.7.2 metrics disclosure: only selection state stays
        # profile-only; the shared gap and learned counts ride
        # metrics documents too.
        require(
            VERDICT["PROFILE_ONLY_V3_FIELDS"].isdisjoint(evidence),
            "metrics contains profile-only verdict authority")
        require(
            VERDICT["METRICS_V3_FIELDS"] <= set(evidence),
            "metrics misses shared gap verdict authority")
    for key in (*VERDICT["COUNTERS"], "slots", "semantic_unverified_slots",
                "unprotected_live_windows", "module_unresolved_slots", "pause_partial", "vendor_interfaces"):
        require(integer(evidence.get(key)), "invalid or missing verdict counter: " + key)
    for key in ("drain_proven", "provider_changed", "templates_truncated"):
        require(type(evidence.get(key)) is bool, "invalid or missing verdict authority: " + key)
    scheduling = evidence.get("scheduling", {})
    require(type(scheduling.get("terminal_drain_truncated")) is bool and
            integer(scheduling.get("sink_dropped_bytes")), "invalid verdict scheduling authority")
    loader = evidence.get("loader_discovery", {})
    for group, keys in VERDICT["LOADER_DISCOVERY_GROUPS"].items():
        require(isinstance(loader.get(group), dict) and all(integer(loader[group].get(key)) for key in keys),
                "invalid verdict loader authority: " + group)
    for key in VERDICT["LOADER_DISCOVERY_COUNTERS"]:
        require(integer(loader.get(key)), "invalid verdict loader counter: " + key)
    require(loader["benign_hits"] <= loader["hits"],
            "loader_discovery benign_hits above hits")
    VERDICT["exact_stop_quiescence"](evidence)
    VERDICT["exact_verdict_classes"](evidence)
    require(evidence.get("completeness") == VERDICT["expected_terminal_completeness"](evidence),
            "completeness conflicts with terminal gap and settlement evidence")


def fixture(text, receipt, cell):
    targets, ledgers, ready, children, scaffolds = [], [], [], [], []
    for line in text.splitlines():
        if line.startswith("TARGET "):
            require(not ready and not ledgers, "fixture target emitted after readiness or ledger")
            targets.append(parse(line[7:]))
        elif line.startswith("LEDGER "):
            require(len(ready) == 1, "fixture ledger emitted before workload READY")
            ledgers.append(parse(line[7:]))
        elif line.startswith("SCAFFOLD "):
            require(len(ready) == 1, "fixture scaffold emitted before workload READY")
            scaffolds.append(parse(line[9:]))
        elif line.startswith("READY "):
            match = re.fullmatch(r"READY pid=([0-9]+)", line)
            require(match is not None, "invalid workload READY")
            ready.append(int(match[1]))
        elif line.startswith("CHILD "):
            match = re.fullmatch(r"CHILD pid=([0-9]+)", line)
            require(match is not None, "invalid workload CHILD")
            children.append(int(match[1]))
    pid = receipt.get("launched_pid")
    require(integer(pid) and pid > 0 and ready == [pid] and receipt.get("ready_pid") == pid,
            "workload READY does not match launched PID")
    require(len(ledgers) == 1, "missing or duplicate complete LEDGER")
    ledger = ledgers[0]
    mt = cell in MT_CELLS
    schema = ledger.get("schema")
    if mt:
        require(schema == "p11scope/public-cli-ledger/v2",
                "MT cells require a ledger v2 return-map proof")
    else:
        require(schema == "p11scope/public-cli-ledger/v1",
                "invalid fixture ledger schema")
    require(ledger.get("pid") == pid and ledger.get("complete") is True,
            "invalid or incomplete fixture ledger")
    if cell in MT_SYSTEM_CELLS:
        require(len(children) == 4 and len(set(children)) == 4 and pid not in children,
                "multi-process workload did not report 4 distinct children")
    names = {NAMES[0]} if cell == "mt-exact" else (set(MT_NAMES) if mt else set(NAMES))
    functions = ledger.get("functions")
    require(isinstance(functions, list), "missing ledger functions")
    expected, errinfo = {}, {}
    for row in functions:
        name = row.get("name")
        require(name in names and name not in expected, "duplicate or unexpected ledger function")
        attempts, successes = row.get("attempts"), row.get("successful")
        if mt:
            require(integer(attempts) and integer(successes) and attempts > 0 and
                    0 <= successes <= attempts, "invalid ledger attempts/successful: " + name)
            counts = row.get("rv_counts")
            require(isinstance(counts, dict) and counts and
                    all(re.fullmatch(r"0x[0-9a-f]{16}", key) is not None and integer(value)
                        for key, value in counts.items()),
                    "invalid ledger return map: " + name)
            require(sum(counts.values()) == attempts and
                    counts.get("0x0000000000000000", 0) == successes,
                    "ledger return map disagrees with attempts/successful: " + name)
            errinfo[name] = (attempts - successes, dict(counts))
        else:
            require(integer(attempts) and integer(successes) and attempts > 0 and attempts == successes,
                    "workload had failed calls or no successful calls")
            errinfo[name] = (0, None)
        if CELL_SCOPES.get(cell, "pid") == "system" and cell not in MT_SYSTEM_CELLS:
            require(attempts == 500, "strict SYSTEM requires 500 successful calls per target: " + name)
        expected[name] = attempts
    require(set(expected) == names, "missing fixture ledger function")
    if mt:
        # The LEDGER totals alone cannot tell sessions/shared/churn apart
        # (mt-shared and mt-churn both total 8000 per function live), so the
        # SCAFFOLD session shape pins the declared workload scenario.
        require(len(scaffolds) == 1, "missing or duplicate SCAFFOLD record")
        scaffold = scaffolds[0]
        for key in ("opens_attempted", "opens_ok", "closes", "finalizes"):
            require(integer(scaffold.get(key)), "invalid scaffold " + key)
        require(scaffold["opens_attempted"] >= scaffold["opens_ok"] and
                scaffold["closes"] == scaffold["opens_ok"] and scaffold["finalizes"] == 1,
                "inconsistent scaffold record: %r" % (scaffold,))
        want_opens = MT_SCAFFOLD_OPENS[cell]
        require(scaffold["opens_ok"] == want_opens,
                "fixture scaffolding diverges from the declared cell: opens_ok=%d, want %d" %
                (scaffold["opens_ok"], want_opens))
    if cell == "mt-errors":
        require(errinfo["C_GenerateRandom"][0] > 0,
                "mt-errors ledger has no failed C_GenerateRandom probes")
    physical, seen = {}, set()
    provider = identity(receipt.get("provider_before"))
    for row in targets:
        name, offset = row.get("name"), row.get("file_offset")
        require(name in names and name not in physical and integer(offset),
                "duplicate, missing or invalid fixture target")
        require(row.get("dev") == list(provider[:2]) and row.get("ino") == provider[2],
                "mapped fixture target differs from independently hashed provider")
        key = (*provider, offset)
        require(key not in seen, "fixture functions share an ambiguous target")
        physical[name] = key
        seen.add(key)
    require(set(physical) == names, "missing fixture target")
    return expected, physical, errinfo, children


def common(receipt, cell):
    require(receipt.get("schema") == "p11scope/public-cli-receipt/v1" and
            receipt.get("cell") == cell, "receipt schema or cell mismatch")
    for key in ("workload_ready", "capture_ready", "ledger_complete"):
        require(receipt.get(key) is True, "missing " + key)
    if cell not in RUN_CELLS:
        require(receipt.get("gate_released") is True, "gate was not safely released")
    for key in ("observer_exit", "workload_exit"):
        require(type(receipt.get(key)) is int and receipt[key] == 0, "nonzero or missing " + key)
    generation = receipt.get("generation")
    if generation is not None:
        require(integer(generation) and generation > 0 and
                type(receipt.get("ready_generation")) is int and
                receipt["ready_generation"] == generation, "workload generation changed")
    require(provider_pin(receipt.get("provider_before")) == provider_pin(receipt.get("provider_after")),
            "provider physical identity or hash changed")


def trace_fork_signature(evidence, cell, expected, workload_children):
    """Typed KI-33 signature for the exact trace-cgroup fork shape, else None.

    The cgroup workload forks one child mid-run: PARTIAL/concrete_gap
    with the lone admitted descendant gap, no skip or module rows, the
    single workload child, and the full per-target ledger (500 each).
    The shape alone only opens the gap gate; trace_judge raises the
    record at the end, after the drain, terminal, truncation,
    loss-identity and aggregate checks have all passed.
    """
    if cell != "trace-cgroup":
        return None
    if not isinstance(evidence, dict):
        return None
    gap_classes = evidence.get("gap_classes")
    observation = gap_classes.get("observation", {}) if isinstance(gap_classes, dict) else {}
    if observation.get("status") != "lossy":
        return None
    if observation.get("causes") != ["pid_descendant_gaps"]:
        return None
    if evidence.get("skipped") != []:
        return None
    if evidence.get("modules_skipped") != []:
        return None
    if (evidence.get("completeness"), evidence.get("verdict_detail")) != ("PARTIAL", "concrete_gap"):
        return None
    gaps = evidence.get("pid_descendant_gaps")
    admitted = evidence.get("pid_descendant_gaps_admitted")
    if type(gaps) is not int or type(admitted) is not int:
        return None
    if not (gaps == 1 and admitted == 1):
        return None
    if len(workload_children) != 1:
        return None
    if not all(type(attempts) is int and attempts == 500 for attempts in expected.values()):
        return None
    return {"cell": cell, "branch": "trace_cgroup_fork_exact_counts"}


def trace_judge(report_text, expected, *, cell=None, workload_children=()):
    try:
        parsed = TRACE["parse_trace_stream"](report_text.splitlines(keepends=True))
    except ValueError as error:
        raise EvidenceError("trace stream malformed: " + str(error))
    total = sum(expected.values())
    for name, want in expected.items():
        got = parsed["per_function"].get(name, 0)
        require(got == want, "trace per-function lines differ from ledger: %s has %d, want %d" % (name, got, want))
    require(parsed["call_lines_total"] >= total,
            "trace delivery/count short of independent ledger: %d lines vs %d ledger" % (
                parsed["call_lines_total"], total))
    require(parsed["truncated"] is False, "trace truncated; line stream is short")
    count = parsed["count_evidence"]
    evidence = parsed["evidence"]
    require(isinstance(evidence, dict), "trace EVIDENCE is not an object")
    for key in LOSS_COUNTERS:
        require(type(evidence.get(key)) is int and evidence[key] == 0, "trace loss or unknown " + key)
    # Retire-window lane, typed like the profile/metrics check below: no
    # trace cell may retire counting coverage with possible loss. Its own
    # check, so a later relaxation of the observation gate cannot let a
    # retire through.
    retired = evidence.get("coverage_retired_slots")
    require(type(retired) is int and retired == 0,
            "trace counting coverage retired mid-capture: coverage_retired_slots=%r" % (retired,))
    observation = evidence.get("gap_classes", {}).get("observation", {})
    ok_exact = observation.get("status") == "exact" and observation.get("causes") == []
    # Smoke ambient arm (v0.7.3): mt-system-trace only. System scope
    # sees ambient short-lived exits as pid_descendant_gaps plus the
    # named discovery deferral; the COUNT twins disclose those via
    # ambient/relaxed arms, but smoke had no arm, so every ambient
    # burst failed a cell that can never pass anyway. Admit the
    # ambient cause family here; the caller still raises
    # Nonqualifying, so smoke never passes. Other smoke cells keep
    # the exact gate (pid/cgroup scope: ambient is out of scope),
    # and qualifying cells are untouched below. Not admitted: any
    # other cause, a non-named skip, an admitted gap, a
    # cause/count mismatch, or any loss, count, retire or drain
    # failure (all checked unchanged).
    causes = observation.get("causes")
    skip_entries = evidence.get("skipped")
    _, other_entries = split_late_programs(skip_entries, CELL_SCOPES.get(cell, "pid"))
    gaps = evidence.get("pid_descendant_gaps", 0)
    admitted = evidence.get("pid_descendant_gaps_admitted")
    ok_ambient = (
        cell == "mt-system-trace"
        and observation.get("status") == "lossy"
        and isinstance(causes, list)
        and len(causes) > 0
        and all(type(cause) is str for cause in causes)
        and len(set(causes)) == len(causes)
        and set(causes) <= {"skipped", "pid_descendant_gaps"}
        and isinstance(skip_entries, list)
        and all(skip == DISCLOSABLE_DISCOVERY_SKIP for skip in other_entries)
        and ("skipped" in causes) == (len(skip_entries) > 0)
        and ("pid_descendant_gaps" in causes) == (type(gaps) is int and gaps > 0)
        and evidence.get("modules_skipped") == []
        and type(admitted) is int and admitted == 0)
    # Setup-call arm (0.8.4): one-file-identity only. The watched
    # programs finish their setup calls before the observer exists, and
    # a wide scope prints `capturing:` before its arming finishes, so
    # the observer sometimes names that pre-attach use
    # (used_before_hooks) or starved first scans (discovery
    # unavailable skips, one or two seen) and sometimes proves exact
    # for the same complete stream. Admit exactly those two causes,
    # every skip pinned to its entry; the caller's per-pid
    # per-function ledger tally is the backstop (it fails the cell
    # when any watched call is missing), and every hard check below
    # (drain, loss identity, aggregates, LOST) runs unchanged.
    starved_skip = {"name": "discovery subject", "reason": "discovery unavailable"}
    ok_setup_use = (
        cell == "one-file-identity"
        and observation.get("status") == "lossy"
        and (causes == ["used_before_hooks"]
             or (causes == ["skipped"]
                 and isinstance(skip_entries, list) and len(skip_entries) >= 1
                 and all(entry == starved_skip for entry in skip_entries)
                 and evidence.get("modules_skipped") == [])))
    fork_signature = trace_fork_signature(evidence, cell, expected, workload_children)
    ok_trace_fork = fork_signature is not None
    require(ok_exact or ok_ambient or ok_trace_fork or ok_setup_use,
            "trace lossy or unknown observation gap class")
    require(evidence.get("drain_proven") is True, "trace drain unproven")
    require(evidence.get("final_drain") is True, "trace final drain unproven")
    terminal = (evidence.get("completeness"), evidence.get("verdict_detail"))
    if ok_trace_fork and not ok_exact:
        require(terminal == ("PARTIAL", "concrete_gap"),
                "trace fork terminal is not PARTIAL/concrete_gap: %r" % (terminal,))
    elif ok_ambient and not ok_exact:
        require(terminal == ("PARTIAL", "concrete_gap"),
                "trace ambient terminal is not PARTIAL/concrete_gap: %r" % (terminal,))
    elif ok_setup_use and not ok_exact:
        require(terminal == ("PARTIAL", "concrete_gap"),
                "trace setup-use terminal is not PARTIAL/concrete_gap: %r" % (terminal,))
    else:
        require(terminal in {("COMPLETE", "clean_proven"), ("PARTIAL", "attribution_only")},
                "trace terminal is not exact (COMPLETE/clean or PARTIAL/attribution-only): %r" % (terminal,))
    require(evidence.get("trace_truncated") is False, "trace truncated flag set")
    semantic_failures = evidence.get("semantic_capture_failures", 0)
    require(type(semantic_failures) is int, "trace semantic failures unknown")
    ok, note = TRACE["trace_crosscheck"](
        lost_total=parsed["lost_total"], event_loss=evidence.get("event_loss", 0),
        stats_returned=count.get("stats_returned", 0), raw_calls=count.get("raw_calls", 0),
        semantic_failures=semantic_failures, truncated=parsed["truncated"])
    require(ok, "trace loss identity broken: " + note)
    require(count.get("stats_returned") == parsed["call_lines_total"],
            "trace kernel aggregate differs from delivered lines: %r vs %d" % (
                count.get("stats_returned"), parsed["call_lines_total"]))
    require(count.get("raw_calls") == parsed["call_lines_total"],
            "trace reduced records differ from delivered lines: %r vs %d" % (
                count.get("raw_calls"), parsed["call_lines_total"]))
    require(count.get("stats_returned") >= total,
            "trace kernel aggregate short of ledger: %r vs %d" % (count.get("stats_returned"), total))
    require(parsed["lost_total"] == 0, "trace LOST reports loss")
    if ok_trace_fork:
        # The gap gate above opened for the exact fork shape only, so
        # every hard check (counts, loss counters, retirement, drain,
        # terminal, truncation, loss identity, aggregates) already ran
        # and passed; this record files the known gap instead of
        # smoking. Any failure raised above and never reaches here.
        gaps = evidence.get("pid_descendant_gaps", 0)
        admitted = evidence.get("pid_descendant_gaps_admitted", 0)
        raise KnownFailing(
            fork_signature,
            "KNOWN-FAILING (KI-33): trace per-function lines match independent "
            "successful ledger; disclosed PARTIAL fork gap: "
            f"pid_descendant_gaps={gaps}; pid_descendant_gaps_admitted={admitted}; "
            "skipped=[]; "
            "per-caller attribution is not established")


def counter_judge(evidence, rows, cell):
    want_mode = COUNTER_MODES[cell]
    collection = evidence.get("counter_collection")
    require(isinstance(collection, dict), "missing counter_collection metadata")
    require(collection.get("mode") == want_mode,
            "counter mode differs from declared cell: %r vs %s" % (collection.get("mode"), want_mode))
    require(integer(collection.get("generation")) and collection["generation"] > 0,
            "invalid counter collection generation")
    window = collection.get("read_window")
    if window is not None:
        require(isinstance(window, dict) and integer(window.get("started_ns")) and
                integer(window.get("finished_ns")) and window["started_ns"] <= window["finished_ns"],
                "invalid counter read window")
    require(collection.get("status") == "fresh", "counter collection is not fresh")
    health = collection.get("health")
    require(isinstance(health, dict) and health.get("saturated") is False and
            health.get("contended") is False, "counter collection health is not OK")
    require(collection.get("discontinuity") is False, "counter collection discontinuity")
    require(collection.get("failure") is None, "counter collection failure")
    duration_ns = 25 * 10**9 if CELL_SCOPES.get(cell, "pid") == "system" else 12 * 10**9
    for row in rows:
        timing = row.get("latency_ns")
        calls = row.get("calls", 0)
        if want_mode == "counts":
            require(timing is None, "counts mode publishes timing")
        elif want_mode == "timestamps":
            require(isinstance(timing, dict), "timestamps mode lacks timing")
            require(timing.get("approximate") is False, "timestamps approximation flag wrong")
            require(timing.get("p50") is None and timing.get("p95") is None and timing.get("p99") is None,
                    "timestamps publishes percentiles")
            total, maximum = timing.get("total"), timing.get("max")
            if calls == 0:
                require(total == 0 and maximum == 0, "idle endpoint timing is not zero")
                continue
            require(integer(total) and total > 0 and integer(maximum) and maximum > 0,
                    "timestamps timing is not positive")
            require(maximum <= total, "timestamps max exceeds total")
            require(maximum < duration_ns and total < duration_ns * max(calls, 1),
                    "timestamps timing outside the capture window")
        else:
            require(isinstance(timing, dict), "latency mode lacks timing")
            require(timing.get("approximate") is True, "latency approximation flag wrong")
            total, maximum = timing.get("total"), timing.get("max")
            if calls == 0:
                require(total == 0 and maximum == 0, "idle endpoint timing is not zero")
                require(timing.get("p50") is None and timing.get("p95") is None and timing.get("p99") is None,
                        "idle endpoint publishes percentiles")
                continue
            require(integer(total) and total > 0 and integer(maximum) and maximum > 0,
                    "latency timing is not positive")
            require(maximum <= total, "latency max exceeds total")
            require(maximum < duration_ns and total < duration_ns * max(calls, 1),
                    "latency timing outside the capture window")
            for key in ("p50", "p95", "p99"):
                value = timing.get(key)
                require(integer(value) and value <= maximum,
                        "latency percentile missing or above max: " + key)


def check_close_row_shape(row, where):
    require(isinstance(row, dict), where + " row is not an object")
    require(set(row) == {"slot", "object", "file_offset", "entered", "returned",
                         "errors", "rv_counts"},
            where + " row carries unexpected keys")
    for key in ("slot", "object", "file_offset", "entered", "returned", "errors"):
        require(integer(row.get(key)), where + " row lacks " + key)
    counts = row.get("rv_counts")
    require(isinstance(counts, dict) and
            all(type(key) is str and integer(value) for key, value in counts.items()),
            where + " row return counts are not a string-keyed u64 map")


def check_close_row(row, slot, offset, want, where):
    check_close_row_shape(row, where)
    require(row["slot"] == slot and row["file_offset"] == offset,
            where + " row differs from the selected endpoint")
    require(row["object"] == 0, where + " row names an unexpected object")
    require(row["entered"] == want and row["returned"] == want,
            where + " row counts differ from the independent ledger")
    require(row["errors"] == 0, where + " row has errors")
    require(row["rv_counts"] == {"0": want},
            where + " row return values are not all clean")


def select_judge(evidence, cell, expected):
    envelope = evidence.get("selected_detail")
    require(isinstance(envelope, dict), "missing selected_detail envelope")
    selection = envelope.get("selection")
    require(isinstance(selection, dict), "missing selection record")
    require(selection.get("endpoint") == "C_Digest", "selection endpoint differs from declared cell")
    require(envelope.get("events") == [], "selection events are not empty")
    if cell == "select-endpoint-pid":
        # The K0 window closed with detail: resolved with no refusal,
        # and exact close products — the broad aggregate bracketing
        # the capture interval plus the selected endpoint's own row.
        require(selection.get("refusal") is None,
                "resolved pid selection carries a refusal: %r" % (selection.get("refusal"),))
        slot, offset = selection.get("slot"), selection.get("file_offset")
        require(integer(slot) and integer(offset),
                "resolved selection lacks slot or file offset")
        require(selection.get("names") == ["C_Digest"], "resolved selection names differ")
        require(set(selection) == {"endpoint", "slot", "file_offset", "names"},
                "resolved selection carries unexpected keys")
        require(envelope.get("lineage") is None,
                "selection lineage present without a lineage window")
        detail = envelope.get("detail")
        require(isinstance(detail, dict), "closed K0 window lacks detail")
        require(set(detail) == {"scope", "unit", "mode", "detail_generation",
                                "mode_mixed", "rows"},
                "Detail carries unexpected keys")
        require(detail.get("scope") == "detail" and detail.get("unit") == "calls" and
                detail.get("mode") == "counts" and detail.get("mode_mixed") is False,
                "Detail shape differs from the declared counts cell")
        generation = detail.get("detail_generation")
        require(type(generation) is int and generation == 1,
                "Detail is not the capture's first generation")
        rows = detail.get("rows")
        require(isinstance(rows, list) and len(rows) == 1,
                "Detail covers exactly the selected endpoint")
        want = expected["C_Digest"]
        check_close_row(rows[0], slot, offset, want, "Detail")
        aggregate = envelope.get("aggregate")
        require(isinstance(aggregate, dict), "closed K0 window lacks aggregate")
        require(set(aggregate) == {"scope", "unit", "mode", "seq_before", "seq_after",
                                   "mode_mixed", "rows"},
                "aggregate carries unexpected keys")
        require(aggregate.get("scope") == "broad" and aggregate.get("unit") == "calls" and
                aggregate.get("mode") == "counts" and aggregate.get("mode_mixed") is False,
                "aggregate shape differs from the declared counts cell")
        before, after = aggregate.get("seq_before"), aggregate.get("seq_after")
        require(integer(before) and integer(after) and after == before + 1,
                "aggregate does not bracket exactly the capture interval")
        grows = aggregate.get("rows")
        require(isinstance(grows, list) and grows, "aggregate has no broad rows")
        hits = [row for row in grows
                if isinstance(row, dict) and row.get("slot") == slot]
        require(len(hits) == 1, "aggregate lacks the selected slot exactly once")
        check_close_row(hits[0], slot, offset, want, "aggregate")
        for row in grows:
            check_close_row_shape(row, "aggregate")
    else:
        require(envelope.get("lineage") is None and envelope.get("aggregate") is None and
                envelope.get("detail") is None, "selection close products present without a closed window")
        require(selection.get("refusal") == "promotion_scope_unsupported",
                "system selection refusal differs from named refusal: %r" % selection.get("refusal"))
        require("slot" not in selection and "file_offset" not in selection and "names" not in selection,
                "unresolved system selection carries resolution")
        require(set(selection) == {"endpoint", "refusal"},
                "unresolved selection carries unexpected keys")


def census_burst_accounting(census_text, *, launched_pid, workload_children,
                            loop_start=None, loop_end=None):
    """(ambient, workload, observer, harness, unknown) exit counts from a census.

    Joins census exits born and exited inside the capture window whose
    ppid chain provably avoids the workload tree (the launched pid plus
    ledger children and their census descendants), the observer tree and
    the harness tree. Kernel-thread, pre-existing, out-of-window and
    birth-unmatched exits never join. A chain that leaves recorded
    census ancestry before init reads as unknown, never foreign: only a
    complete chain to pid 0 that touches no root joins as ambient.
    Raises EvidenceError on malformed census evidence, so a corrupt
    census fails closed instead of weakening the gate. Pid allocation is
    sequential and the window is seconds, so a pid names one generation
    here and chains resolve on latest ancestry. The window is the census
    capturing/settled markers clamped to the product's own loop_start /
    loop_end monotonic bounds when those integers are present.
    """
    rows = []
    for lineno, line in enumerate(census_text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = parse(line)
        except ValueError as error:
            raise EvidenceError("census line %d is not JSON: %s" % (lineno, error))
        require(isinstance(row, dict), "census line %d is not an object" % lineno)
        rows.append(row)
    require(rows and rows[0].get("type") == "header", "census has no header")
    header = rows[0]
    require(header.get("schema") == CENSUS_SCHEMA, "census schema mismatch")
    require(header.get("workload_pid") == launched_pid,
            "census workload %r does not match launched pid %r"
            % (header.get("workload_pid"), launched_pid))
    observers = [row["pid"] for row in rows if row.get("type") == "observer"]
    require(len(observers) == 1 and integer(observers[0]) and observers[0] > 0,
            "census names no single observer pid")
    observer_pid = observers[0]
    harness_pids = [row["pid"] for row in rows if row.get("type") == "harness"]
    require(len(harness_pids) <= 1
            and all(integer(pid) and pid > 0 for pid in harness_pids),
            "census harness root is malformed")
    harness_pid = harness_pids[0] if harness_pids else None
    markers = {}
    for row in rows:
        if row.get("type") == "marker" and row.get("name") in ("capturing", "settled"):
            markers.setdefault(row["name"], row.get("seen_mono_ns"))
    require(integer(markers.get("capturing")) and integer(markers.get("settled"))
            and markers["capturing"] <= markers["settled"],
            "census capture window is missing or unordered")
    start, end = markers["capturing"], markers["settled"]
    if integer(loop_start) and loop_start > start:
        start = loop_start
    if integer(loop_end) and loop_end < end:
        end = loop_end
    ancestry = {}
    births = {}
    for row in rows:
        kind = row.get("type")
        if kind not in ("baseline", "birth"):
            continue
        pid = row.get("pid")
        require(integer(pid) and pid > 0, "census ancestry pid is malformed")
        require(type(row.get("ppid")) is int and row["ppid"] >= 0,
                "census ancestry ppid is malformed")
        require(integer(row.get("starttime")), "census ancestry starttime is malformed")
        require(integer(row.get("flags")), "census ancestry flags are malformed")
        ancestry[pid] = row["ppid"]
        if kind == "birth":
            require(integer(row.get("seen_mono_ns")), "census birth has no seen time")
            births[(pid, row["starttime"])] = (row["seen_mono_ns"], row["flags"])
    workload_roots = set([launched_pid] + list(workload_children))

    def tree_of(pid):
        seen = set()
        while pid not in seen:
            seen.add(pid)
            if pid in workload_roots:
                return "workload"
            if pid == observer_pid:
                return "observer"
            if harness_pid is not None and pid == harness_pid:
                return "harness"
            if pid not in ancestry:
                # A complete chain ends at init's parent 0; anything
                # else left recorded ancestry mid-chain and is unknown.
                return "foreign" if pid == 0 else None
            pid = ancestry[pid]
        return None

    ambient = workload_observed = observer_observed = 0
    harness_observed = unknown = 0
    counted = set()
    for row in rows:
        if row.get("type") != "exit":
            continue
        pid = row.get("pid")
        born, exited = row.get("birth_seen_mono_ns"), row.get("exit_seen_mono_ns")
        require(integer(pid) and pid > 0 and integer(exited), "census exit is malformed")
        key = (pid, row.get("starttime"))
        require(key not in counted, "census exit is recorded twice")
        counted.add(key)
        if born is None or not integer(born):
            continue
        if not (start <= born <= end and start <= exited <= end):
            continue
        birth = births.get((pid, row.get("starttime")))
        if birth is None or birth[0] != born:
            continue
        if birth[1] & PF_KTHREAD:
            continue
        tree = tree_of(pid)
        if tree == "workload":
            workload_observed += 1
        elif tree == "observer":
            observer_observed += 1
        elif tree == "harness":
            harness_observed += 1
        elif tree == "foreign":
            ambient += 1
        elif tree is None:
            unknown += 1
    return ambient, workload_observed, observer_observed, harness_observed, unknown


def strict_object(pairs):
    """json object_pairs_hook twin of unique_object for the None-flow
    census path: a repeated key raises ValueError, refusing the whole
    census, instead of Nonqualifying."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: " + key)
        result[key] = value
    return result


def census_field_ok(kind, field, value, row, present):
    """True when a census row field value is inside its tabled domain.
    The only field validator on the multi-skip path: every entry of
    CENSUS_FIELD_DOMAINS dispatches here."""
    spec, _fact = CENSUS_FIELD_DOMAINS[(kind, field)]
    shape = spec[0]
    if shape == "range":
        _shape, lo, hi = spec
        return type(value) is int and lo <= value <= hi
    if shape == "enum":
        return value in spec[1]
    if shape == "nullor_range":
        _shape, lo, hi = spec
        return present and (value is None or (type(value) is int and lo <= value <= hi))
    if shape == "cond":
        _shape, lo, hi = spec
        if not (type(value) is int and lo <= value <= hi):
            return False
        if value != 0:
            return True
        pid, flags = row.get("pid"), row.get("flags")
        return pid == 1 or (type(flags) is int and (flags & PF_KTHREAD) != 0)
    raise AssertionError("unknown census domain spec: %r" % (spec,))


def census_row_fact(kind, row):
    """None when every tabled field of a census row validates, else the
    failed allowlist fact from the table entry."""
    for (key_kind, field), (_spec, fact) in CENSUS_FIELD_DOMAINS.items():
        if key_kind != kind:
            continue
        if not census_field_ok(kind, field, row.get(field), row, field in row):
            return fact
    return None


MULTISKIP_FACT_REASONS = {
    "a": "census failed strict parse",
    "b": "census pid outside the producer range",
    "e": "extra skips exceed the ambient set",
    "f": "skip reason not ambient-allowed",
}


def mt_system_multiskip_verdict(skipped, census_text, *, launched_pid, mode="profile"):
    """(verdict, failed_fact, ambient) for the mt-system multi-skip
    allowlist. Default refuse: the cell qualifies only when every
    proven fact holds — (a) the census parses strictly, (b) every
    census pid is within the range the producer can name, (c) set
    members started strictly before the workload root, (d) set
    members are not kthreads, (e) the extra skip count fits the
    admitted set, (f) every skip reason is ambient-allowed.

    Facts (c) and (d) are membership predicates: baseline rows are
    alive at the sweep, so a member with a pre-root starttime was
    alive at workload start, and violators are excluded rather than
    refused wholesale; refusal then names (e). Any other unproven
    fact refuses naming itself. Every field validates through the
    CENSUS_FIELD_DOMAINS table only; row order beyond a leading
    header, cardinality, binding and uniqueness stay structural.
    On pass, ambient is the admitted set size; on refusal it is
    None. This is a bound, not a one-to-one match: the product
    publishes no per-skip identity, so the count only caps how many
    extra skips ambient noise can explain."""
    if not (isinstance(skipped, list) and len(skipped) > 1
            and all(is_disclosable(skip, mode) for skip in skipped)):
        return (False, "f", None)
    if not isinstance(census_text, str) or type(launched_pid) is not int:
        return (False, "a", None)
    header_seen = trailer_seen = False
    first = True
    seen_pids = set()
    baselines = []
    markers = {}
    observers = harness = 0
    for line in census_text.splitlines():
        try:
            row = json.loads(line, object_pairs_hook=strict_object)
        except ValueError:
            return (False, "a", None)
        if not isinstance(row, dict):
            return (False, "a", None)
        kind = row.get("type")
        failed = census_row_fact("*", row)
        if failed is not None:
            return (False, failed, None)
        if first:
            if kind != "header":
                return (False, "a", None)
            first = False
        if kind == "header":
            if header_seen:
                return (False, "a", None)
            header_seen = True
            failed = census_row_fact(kind, row)
            if failed is not None:
                return (False, failed, None)
            if row.get("workload_pid") != launched_pid:
                return (False, "a", None)
        elif kind == "baseline":
            failed = census_row_fact(kind, row)
            if failed is not None:
                return (False, failed, None)
            pid = row["pid"]
            if pid in seen_pids:
                # The baseline is a snapshot: one row per live pid.
                # A repeated row is corruption, and counting it would
                # inflate the bound, so the census proves nothing.
                return (False, "a", None)
            seen_pids.add(pid)
            baselines.append((pid, row["flags"], row["starttime"]))
        elif kind == "birth":
            failed = census_row_fact(kind, row)
            if failed is not None:
                return (False, failed, None)
        elif kind == "ephemeral":
            failed = census_row_fact(kind, row)
            if failed is not None:
                return (False, failed, None)
        elif kind == "exit":
            failed = census_row_fact(kind, row)
            if failed is not None:
                return (False, failed, None)
        elif kind == "marker":
            failed = census_row_fact(kind, row)
            if failed is not None:
                return (False, failed, None)
            name = row.get("name")
            if name in markers:
                return (False, "a", None)
            markers[name] = row["seen_mono_ns"]
        elif kind == "trailer":
            if trailer_seen:
                return (False, "a", None)
            trailer_seen = True
            failed = census_row_fact(kind, row)
            if failed is not None:
                return (False, failed, None)
        elif kind == "observer":
            observers += 1
            if observers > 1:
                return (False, "a", None)
            failed = census_row_fact(kind, row)
            if failed is not None:
                return (False, failed, None)
        elif kind == "harness":
            harness += 1
            if harness > 1:
                return (False, "a", None)
            failed = census_row_fact(kind, row)
            if failed is not None:
                return (False, failed, None)
        else:
            # Unreachable while the dispatch above accepts exactly the
            # handled kinds; a new kind without a branch refuses here
            # rather than slipping through unvalidated.
            return (False, "a", None)
    if not header_seen:
        return (False, "a", None)
    if markers.get("capturing") is None or markers.get("settled") is None:
        return (False, "a", None)
    if markers["capturing"] > markers["settled"]:
        return (False, "a", None)
    root_start = None
    for pid, _flags, starttime in baselines:
        if pid == launched_pid:
            root_start = starttime
            break
    if root_start is None:
        return (False, "a", None)
    ambient = sum(1 for _pid, flags, starttime in baselines
                  if starttime < root_start and (flags & PF_KTHREAD) == 0)
    if len(skipped) - 1 > ambient:
        return (False, "e", None)
    return (True, None, ambient)


def ki47_burst_signature(evidence, cell):
    """Typed KI-47 signature for the exact ambient-burst shape, else None.

    The burst of short-lived processes started by other programs during a
    --system capture on the four counter/select system cells reads PARTIAL
    with exact owned counts. Every condition below must hold; any other
    shape returns None so the caller stays FAIL. Conditions: the cell is
    one of KI47_CELLS; observation is lossy limited to
    [skipped, pid_descendant_gaps]; the single typed metrics short-lived
    row; no modules skipped; PARTIAL/concrete_gap; gaps > 1 with
    0 <= admitted < gaps (the row files only past admitted); zero
    loss counters; complete rings (every
    present ring dropped/queued/unexplained zero with consumed ==
    produced, discovery present with produced > 0); proven drain and
    quiescence (drain proven, proven stop with no post-Q record, zero
    sink drops, untruncated terminal drain, zero capture/detach loss);
    no retired coverage and no rebuild gaps. Attribution and semantics
    classes are not gated here: the system counts cell discloses them
    via PARTIAL without failing, like the strict arms above.
    """
    if cell not in KI47_CELLS:
        return None
    if not isinstance(evidence, dict):
        return None
    gap_classes = evidence.get("gap_classes")
    observation = gap_classes.get("observation", {}) if isinstance(gap_classes, dict) else {}
    if observation.get("status") != "lossy":
        return None
    if observation.get("causes") != ["skipped", "pid_descendant_gaps"]:
        return None
    if evidence.get("skipped") != [METRICS_SHORT_LIVED_SKIP]:
        return None
    if evidence.get("modules_skipped") != []:
        return None
    if (evidence.get("completeness"), evidence.get("verdict_detail")) != ("PARTIAL", "concrete_gap"):
        return None
    gaps = evidence.get("pid_descendant_gaps")
    admitted = evidence.get("pid_descendant_gaps_admitted")
    if type(gaps) is not int or type(admitted) is not int:
        return None
    if not (gaps > 1 and 0 <= admitted < gaps):
        return None
    for key in LOSS_COUNTERS:
        value = evidence.get(key)
        if type(value) is not int or value != 0:
            return None
    accounting = evidence.get("ring_accounting")
    if not isinstance(accounting, dict):
        return None
    for ring, account in accounting.items():
        if ring not in ("discovery", "events"):
            return None
        if not isinstance(account, dict):
            return None
        for key in ("produced", "consumed", "dropped"):
            value = account.get(key)
            if type(value) is not int:
                return None
        if account.get("dropped") != 0:
            return None
        if account.get("consumed") != account.get("produced"):
            return None
        for key in ("still_queued", "unexplained"):
            if key not in account:
                return None
            value = account.get(key)
            if type(value) is not int or value != 0:
                return None
    discovery = accounting.get("discovery")
    if not isinstance(discovery, dict) or discovery.get("produced", 0) <= 0:
        return None
    if evidence.get("drain_proven") is not True:
        return None
    if evidence.get("stop_quiescence") != {"state": "proven", "post_q_events": False,
                                           "post_q_discovery": False}:
        return None
    scheduling = evidence.get("scheduling")
    if not isinstance(scheduling, dict):
        return None
    sink = scheduling.get("sink_dropped_bytes")
    if type(sink) is not int or sink != 0:
        return None
    if scheduling.get("terminal_drain_truncated") is not False:
        return None
    for key in ("capture_event_loss", "capture_discovery_loss",
                "detach_event_loss", "detach_discovery_loss"):
        value = scheduling.get(key)
        if type(value) is not int or value != 0:
            return None
    retired = evidence.get("coverage_retired_slots")
    if type(retired) is not int or retired != 0:
        return None
    rebuild = evidence.get("multi_rebuild_gaps")
    if type(rebuild) is not int or rebuild != 0:
        return None
    return {"cell": cell, "branch": KI47_BRANCH}


def ki33_fork_signature(evidence, cell, expected, workload_children):
    """Typed KI-33 signature for the exact profile-cgroup fork shape, else None.

    The cgroup workload forks one child mid-run: PARTIAL/concrete_gap
    with the lone admitted descendant gap, no skip or module rows, the
    single workload child, and the full per-target ledger (500 each).
    The shape alone only opens the gap gate; the judge raises the
    record at the end, after counts, ownership, kernel, attach and
    terminal checks have all passed.
    """
    if cell != "profile-cgroup":
        return None
    if not isinstance(evidence, dict):
        return None
    gap_classes = evidence.get("gap_classes")
    observation = gap_classes.get("observation", {}) if isinstance(gap_classes, dict) else {}
    if observation.get("status") != "lossy":
        return None
    if observation.get("causes") != ["pid_descendant_gaps"]:
        return None
    if evidence.get("skipped") != []:
        return None
    if evidence.get("modules_skipped") != []:
        return None
    if (evidence.get("completeness"), evidence.get("verdict_detail")) != ("PARTIAL", "concrete_gap"):
        return None
    gaps = evidence.get("pid_descendant_gaps")
    admitted = evidence.get("pid_descendant_gaps_admitted")
    if type(gaps) is not int or type(admitted) is not int:
        return None
    if not (gaps == 1 and admitted == 1):
        return None
    if len(workload_children) != 1:
        return None
    if not all(type(attempts) is int and attempts == 500 for attempts in expected.values()):
        return None
    return {"cell": cell, "branch": "cgroup_fork_exact_counts"}


def rocky_f1_gap_signature(evidence, cell):
    """Typed rocky-f1 signature for the exact F1 fanotify shape, else None.

    F1 (controller ruling fix1): on the Rocky 5.14 vendor kernel file
    learning is unavailable, so a system-scope profile capture
    discloses exactly one learned-unavailable skip with a
    lossy/skipped observation, no skipped modules, zero descendant
    gaps and zeroed loss counters. Every condition below must hold;
    any other shape returns None so the caller stays FAIL. The
    --allow-rocky-f1-gap flag (rocky leg only) opens the gap gate
    for this shape alone, runs every later check, and files this
    record; the record is the whole acceptance, never a blanket
    skip. Lane, mode, scope and loss counters are pinned by the
    pre-gate checks before this shape is read; the profile-mode pin
    is restated here so the record only ever covers profile mode.
    """
    if CELL_SCOPES.get(cell) != "system":
        return None
    mode = "metrics" if cell in METRICS_CELLS else "profile"
    if mode != "profile" or cell in SMOKE_CELLS:
        return None
    if not isinstance(evidence, dict):
        return None
    gap_classes = evidence.get("gap_classes")
    observation = gap_classes.get("observation", {}) if isinstance(gap_classes, dict) else {}
    if observation.get("status") != "lossy":
        return None
    if observation.get("causes") != ["skipped"]:
        return None
    if evidence.get("skipped") != [LEARNED_UNAVAILABLE_SKIP]:
        return None
    if evidence.get("modules_skipped") != []:
        return None
    gaps = evidence.get("pid_descendant_gaps")
    if type(gaps) is not int or gaps != 0:
        return None
    for key in LOSS_COUNTERS:
        value = evidence.get(key)
        if type(value) is not int or value != 0:
            return None
    return {"cell": cell, "branch": ROCKY_F1_BRANCH, "lane": mode,
            "mode": mode, "known_gap": "rocky_f1",
            "all_other_checks": "pass"}


def run_judge(evidence):
    require(evidence.get("pause") == "sigstop", "run pause is not confirmed sigstop")
    attempts, confirmed, partial = (evidence.get("pause_attempts"), evidence.get("pause_confirmed"),
                                    evidence.get("pause_partial"))
    require(integer(attempts) and attempts > 0, "run pause attempted nothing")
    require(confirmed == attempts and partial == 0,
            "run pause is not fully confirmed")
    require(evidence.get("child_still_running") is False, "run child still running")


def owned_counts(report, evidence, receipt, physical, expected, errinfo):
    """Prove the owned physical-provider counts against the ledger.

    Raises EvidenceError on a definite contradiction (an unadmitted
    provider, a missing target, a count, error or return-map
    mismatch, an unsettled return, a renamed target or a foreign
    publishing module); returns the function rows and the
    uncertainty notes that keep a cell from qualifying without
    contradicting it. judge() runs this after the gap gate; on the
    profile-cgroup fork path the KI-33 arm opens the gate so a
    shortfall raises the count detail here, while the typed record
    issues at the end only when every check has passed.
    """
    provider = identity(receipt["provider_before"])
    admitted = evidence.get("discovery")
    require(isinstance(admitted, list) and any(identity(row) == provider for row in admitted
            if isinstance(row, dict) and row.get("sha256") is not None), "owned provider not admitted")
    rows = report.get("functions")
    require(isinstance(rows, list), "missing functions")
    observed = {}
    unknown = []
    uncertainty = []
    for row in rows:
        ownership(row)
        require(integer(row.get("calls")), "invalid function count")
        require(isinstance(row.get("names"), list) and all(isinstance(name, str) for name in row["names"]),
                "invalid function names")
        for counter in ("errors", "in_flight", "pending_returns"):
            require(integer(row.get(counter)), "invalid function return counter: " + counter)
        target = row.get("target")
        require(isinstance(target, dict) and integer(target.get("file_offset")), "invalid physical target")
        obj = target.get("object")
        if obj is None:
            unknown.append(row)
            uncertainty.append("missing physical target identity; counts are unattributable")
            continue
        key = (*identity(obj), target["file_offset"])
        require(key not in observed, "duplicate observed physical target")
        observed[key] = row
    if receipt.get("count_domain") != "owned-provider":
        uncertainty.append("shared or unknown count domain; provider totals cannot prove per-caller coverage")
    # Definite contradictions and coverage failures have priority over uncertainty.
    # A null-object row at the expected offset can only keep identity unknown; it
    # never supplies a qualifying match and never excuses a known row's deficit.
    for name, key in physical.items():
        want_errors, want_rv = errinfo[name]
        if key not in observed:
            possible = [row for row in unknown if row["target"]["file_offset"] == key[-1]]
            require(any(row["calls"] == expected[name] and name in row["names"] and
                        row["errors"] == want_errors and
                        all(row[counter] == 0 for counter in ("in_flight", "pending_returns")) and
                        (want_rv is None or row.get("rv_counts") == want_rv)
                        for row in possible), "missing owned physical target: " + name)
            continue
        row = observed[key]
        require(type(row.get("calls")) is int and row["calls"] == expected[name],
                "owned target count differs from independent ledger: " + name)
        require(type(row.get("errors")) is int and row["errors"] == want_errors,
                "owned target error count differs from independent ledger: " + name)
        for counter in ("in_flight", "pending_returns"):
            require(type(row.get(counter)) is int and row[counter] == 0,
                    "owned target has unsettled returns: " + name)
        if want_rv is not None:
            require(row.get("rv_counts") == want_rv,
                    "owned target return map differs from independent ledger: " + name)
        require(isinstance(row.get("names"), list) and name in row["names"],
                "physical target semantic name differs: " + name)
        owner = ownership(row)
        if owner is None:
            uncertainty.append("shared, unresolved or unpinned module count domain: " + name)
        else:
            require(owner == provider, "owned target has a different publishing module: " + name)
    return rows, uncertainty


def judge(report_text, ledger_text, receipt, cell, *, allow_pid_descendant_gaps=False,
          allow_66_discovery_gap=False, allow_rocky_f1_gap=False, census_text=None):
    require(cell in COUNT_CELLS | SMOKE_CELLS, "undeclared cell")
    # Ruling CI-GAP-1: only the hosted-runner host system cells may disclose
    # short-lived descendant exits as runner noise, via an explicit flag.
    # Ruling U1 (controller): on `mt-system` only, the same flag also
    # discloses the named discovery-skip pair above. Each named cause may
    # be present or absent with its count printed; owned counts stay
    # exact and any other cause still fails.
    relaxed = (cell == "system" or cell in MT_SYSTEM_CELLS) and allow_pid_descendant_gaps is True
    # Flake-66: the 6.6 leg rarely reports PARTIAL with exactly one
    # redacted discovery skip while every count stays exact. The harness
    # passes the flag on 6.6 kernels only, for select-endpoint-system
    # only; the exact record below is the whole acceptance, never a
    # blanket skip.
    gap66 = cell == "select-endpoint-system" and allow_66_discovery_gap is True
    common(receipt, cell)
    expected, physical, errinfo, workload_children = fixture(ledger_text, receipt, cell)
    if cell in SMOKE_CELLS:
        trace_judge(report_text, expected, cell=cell, workload_children=workload_children)
        raise Nonqualifying(
            "trace: the calls and the counted losses match the workload, but the text does not "
            "say which provider file each call went to, so the files are not checked")
    report = parse(report_text)
    schema = "p11scope/observed-profile/v3-metrics" if cell in METRICS_CELLS else "p11scope/observed-profile/v3"
    require(report.get("schema") == schema, "unsupported or wrong cell profile schema")
    mode = "metrics" if cell in METRICS_CELLS else "profile"
    require(report.get("lane") == mode and report.get("capture", {}).get("mode") == mode,
            "report lane or capture mode differs from declared cell/schema")
    scope = CELL_SCOPES.get(cell, "pid")
    require(receipt.get("scope") == scope and report.get("capture", {}).get("scope") == scope,
            "receipt or report capture scope differs from declared cell")
    evidence = report.get("evidence")
    require(isinstance(evidence, dict), "missing capture evidence")
    for key in LOSS_COUNTERS:
        require(type(evidence.get(key)) is int and evidence[key] == 0, "loss or unknown " + key)
    observation = evidence.get("gap_classes", {}).get("observation", {})
    ok_exact = observation.get("status") == "exact" and observation.get("causes") == []
    # Controller ruling 2026-11-09 07:50: every system-scope cell
    # qualifies the honest ambient-generation gap -- exactly causes
    # ["skipped", "pid_descendant_gaps"] with every skip the named
    # redacted discovery pair -- in strict and flagged modes alike.
    # Owned counts stay exact (checked below), owned loss stays zero
    # (checked above) and any other class still fails.
    skip_entries = evidence.get("skipped", [])
    # v0.7.2 metrics disclosure (fix1): the scope row is an expected
    # companion row, never ambient evidence. Strip at most one exact
    # row before classifying; the remainder must satisfy the
    # pre-existing strict rules unchanged, so the row explains only
    # the short-lived gaps the producer counted beside it. The row
    # rides metrics documents only, at most once; a profile
    # document carrying it, or two rows, still fails (a leftover
    # row fails every all-disclosable test below).
    late_programs, other_entries = split_late_programs(skip_entries, scope)
    entries = other_entries if isinstance(other_entries, list) else []
    metrics_rows = [skip for skip in entries
                    if isinstance(skip, dict) and skip == METRICS_SHORT_LIVED_SKIP]
    ok_metrics_row = (
        len(metrics_rows) <= 1
        and (not metrics_rows or mode == "metrics"))
    stripped = list(entries)
    if metrics_rows:
        stripped.remove(METRICS_SHORT_LIVED_SKIP)
    ok_ambient = (
        scope == "system"
        and observation.get("status") == "lossy"
        and observation.get("causes") == ["skipped", "pid_descendant_gaps"]
        and isinstance(skip_entries, list)
        and len(stripped) + len(late_programs) >= 1
        and ok_metrics_row
        and all(is_disclosable(skip, mode) for skip in stripped)
        and evidence.get("modules_skipped") == [])
    # Ambient-skip lane 2026-11-10 (extends the Round-2 mt-system-only
    # pin): quiet vng guests show the lone named discovery skip on any
    # system-scope cell and on cgroup scope (a tick-quantum deferral
    # with the refresh retained and served later: no exit, zero loss,
    # exact owned counts). The quiet half qualifies strict scope-wide,
    # with exactly one named skip and gaps pinned at zero (both lanes
    # carry the gap keys since the v0.7.2 metrics disclosure);
    # owned counts stay exact (checked below), owned loss stays zero
    # (checked above) and any other class still fails.
    ok_quiet = (
        scope in ("system", "cgroup")
        and observation.get("status") == "lossy"
        and observation.get("causes") == ["skipped"]
        and (is_one_disclosable(other_entries, mode)
             or (other_entries == [] and len(late_programs) > 0))
        and evidence.get("modules_skipped") == []
        and evidence.get("pid_descendant_gaps", 0) == 0)
    # Multi-skip lane, allowlist form: the mt-system cells keep exact
    # counts for the processes the test spawns, so the first closed
    # deferral is the test-attributable share (the quiet single above)
    # and the cell qualifies only when every allowlisted fact holds
    # (see mt_system_multiskip_verdict). Default refuse: any unproven
    # fact raises naming it, so the refusal carries the failed fact
    # instead of a bare gap verdict. Strict-only, like the burst lane:
    # relaxed mode never parses the census, and its skip-family arm
    # already discloses these shapes (it subsumes this arm's shape),
    # so the census verdict cannot change a relaxed cell.
    ok_multi_skip = False
    multi_skip_extra = multi_skip_ambient = None
    if (not relaxed
            and cell in MT_SYSTEM_CELLS
            and scope == "system"
            and observation.get("status") == "lossy"
            and observation.get("causes") == ["skipped"]
            and isinstance(other_entries, list)
            and len(other_entries) > 1
            and evidence.get("modules_skipped") == []
            and evidence.get("pid_descendant_gaps", 0) == 0):
        verdict, failed, ambient = mt_system_multiskip_verdict(
            other_entries, census_text, launched_pid=receipt.get("launched_pid"),
            mode=mode)
        if verdict:
            ok_multi_skip = True
            multi_skip_extra, multi_skip_ambient = len(other_entries) - 1, ambient
        else:
            raise EvidenceError(
                "lossy or unknown observation gap class; multi-skip refused: %s (fact %s)"
                % (MULTISKIP_FACT_REASONS[failed], failed))
    # No exit-ambient arm: the public mid-flight row also projects
    # the engine's live stale-deferral mark (filed for a still-live
    # process with the view retained), so it proves no exit. An exit
    # excuse requires proof the process actually exited; until the
    # producer publishes per-row proof, every report carrying the row
    # fails closed at the gap gate, in every mode. The quiet arm above
    # keeps the pure single-deferral shape.
    # Wave-1 lone-gap lane 2026-11-12 (extends the Nov-9 ambient
    # ruling to the system and mt-system cells): quiet VNG guests
    # disclose exactly one ambient descendant exit with no skip
    # (60906ccca stopped filing the bogus B4 post-ready window gap,
    # and the exit itself predates wave 1 on every leg, previously
    # bundled into the ambient shape). Both system-scope count cells
    # accept exactly that one disclosed gap with exact owned counts
    # (checked below), zero loss (checked above) and no other class;
    # any other cell, cause set, skip or gap count (zero, two or
    # more) still fails. The ceiling is exactly one, never nonzero:
    # two ambient exits are not a lone gap.
    # Metrics twin retired (fix4): the row-only single-gap shape on
    # metrics cells is no longer called ambient. Profile cells keep
    # the original row-less lone arm (mode-gated: a row-less lone
    # shape on a metrics cell has no typed cause and fails closed).
    ok_lone_gap = (
        mode == "profile"
        and (cell == "system" or cell in MT_SYSTEM_CELLS)
        and observation.get("status") == "lossy"
        and observation.get("causes") == ["pid_descendant_gaps"]
        and skip_entries == []
        and evidence.get("modules_skipped") == []
        and type(evidence.get("pid_descendant_gaps", 0)) is int
        and evidence.get("pid_descendant_gaps", 0) == 1)
    # Fix4 partial-exact arm (controller ruling): the strict
    # system-scope metrics cells and mt-system-metrics assert only
    # what is provable for the row-only single-gap shape -- (a) the
    # run reads PARTIAL/concrete_gap, never COMPLETE; (b) the
    # workload ledger counts stay exact (checked below: this arm
    # only opens the gap gate, it never waives the counts); (c) the
    # gap carries the one product-emitted typed row; (d) no gap is
    # admitted (an admitted member could be the workload itself, so
    # admitted > 0 fails). The ceiling stays exactly one.
    ok_partial_exact = (
        cell in PARTIAL_EXACT_SYSTEM_METRICS_CELLS
        and observation.get("status") == "lossy"
        and observation.get("causes") == ["skipped", "pid_descendant_gaps"]
        and skip_entries == [METRICS_SHORT_LIVED_SKIP]
        and evidence.get("modules_skipped") == []
        and type(evidence.get("pid_descendant_gaps", 0)) is int
        and evidence.get("pid_descendant_gaps", 0) == 1
        and (evidence.get("completeness"), evidence.get("verdict_detail")) == (
            "PARTIAL", "concrete_gap")
        and type(evidence.get("pid_descendant_gaps_admitted", 0)) is int
        and evidence.get("pid_descendant_gaps_admitted", 0) == 0)
    # KI-47 ambient-burst arm (owner decision 2026-12-04): the exact burst
    # shape on the four --system counter/select cells opens the gap gate
    # like ok_partial_exact, but the cell reports KNOWN-FAILING (KI-47)
    # after counts prove exact (raised below), never PASS. Any other
    # shape stays FAIL.
    ki47_signature = ki47_burst_signature(evidence, cell)
    ok_ki47_burst = ki47_signature is not None
    # KI-38 pin (v0.7.2): metrics-cgroup asserts the documented fork
    # shape with exact equality on typed records. The engine counts
    # one pid_descendant_gaps per mid-run admission, so the fork child
    # of the cgroup workload always reads PARTIAL with exact owned
    # counts (docs/known-limitations.md KI-38, docs/usage.md). The
    # ledger reads 500 attempts per function (parent 250 + child
    # 250), and the count check below then proves the child's calls
    # were observed. All loss counters stay zero (checked above).
    # Reachable only through the metrics-cgroup gate below: any
    # other shape on this cell -- including the old exact shape --
    # fails.
    ok_cgroup_fork = (
        observation.get("status") == "lossy"
        and observation.get("causes") == ["pid_descendant_gaps"]
        and evidence.get("skipped") == []
        and evidence.get("modules_skipped") == []
        and (evidence.get("completeness"), evidence.get("verdict_detail")) == (
            "PARTIAL", "concrete_gap")
        and type(evidence.get("pid_descendant_gaps")) is int
        and evidence.get("pid_descendant_gaps") == 1
        and type(evidence.get("pid_descendant_gaps_admitted")) is int
        and evidence.get("pid_descendant_gaps_admitted") == 1
        and len(workload_children) == 1
        and all(type(attempts) is int and attempts == 500
                for attempts in expected.values()))
    # KI-33 arm: the same fork disclosure on profile-cgroup opens the
    # gap gate so every later check can still contradict it; the typed
    # record issues at the end, after counts, ownership, kernel,
    # attach and terminal checks have all passed.
    ki33_signature = ki33_fork_signature(evidence, cell, expected, workload_children)
    ok_ki33_fork = ki33_signature is not None
    # Loader-quiet lane 2026-11-17 (K1, v0.8.0 integration): system-scope
    # captures of short-lived workloads (mt-system's forked children) race
    # loader arming against exit: a view alive at arm time but gone before
    # binding records a single unbound loader context with no hits. The gap
    # is honestly disclosed (PARTIAL/concrete_gap) with exact owned counts
    # (checked below), zero loss (checked above) and the lone named
    # discovery skip. Strict and relaxed accept exactly that transient
    # shape: one unavailable strategy, zero hits, no descendant gaps, no
    # other class.
    # Two unbound contexts, any hit, or any further cause still fails.
    _loader = evidence.get("loader_discovery")
    _loader = _loader if isinstance(_loader, dict) else {}
    _strategies = _loader.get("strategies")
    _strategies = _strategies if isinstance(_strategies, dict) else {}
    ok_loader_quiet = (
        (cell == "system" or cell in MT_SYSTEM_CELLS)
        and observation.get("status") == "lossy"
        and observation.get("causes") == ["skipped", "loader_discovery"]
        and is_one_disclosable(other_entries, mode)
        and evidence.get("modules_skipped") == []
        and evidence.get("pid_descendant_gaps", 0) == 0
        and _strategies.get("unavailable") == 1
        and _loader.get("hits") == 0)
    # Learned first-use lane 2026-11-22 (controller brief: accept
    # the legitimate counted first-use disclosure shape): a
    # file-changed learned pin that the retry stages files the one
    # fixed first-use row for its uncovered provider, with the
    # staged count in evidence.learned_staged_files. The honest
    # disclosure qualifies strict and relaxed alike on the
    # system-scope count cells with exact owned counts (checked
    # below), zero loss (checked above) and runner noise: exactly
    # one first-use skip, exactly one staged file, zero learning
    # loss and cap excess, nonzero descendant gaps, no other class.
    # The folded prearm refusal (zero stagings) is a real loss and
    # still fails; two stagings, any other row, any loss, or any further
    # cause still fails. The row of a table read late may stand beside it:
    # the provider under test was mapped before the capture, so the one
    # staged file is another one, and the owned counts stay exact. A quiet (zero-gap) first-use stays a new
    # shape until observed.
    ok_learned_first_use = (
        (cell == "system" or cell in MT_SYSTEM_CELLS)
        and observation.get("status") == "lossy"
        and observation.get("causes") == ["skipped", "pid_descendant_gaps"]
        and other_entries in ([LEARNED_FIRST_USE_SKIP],
                              [LEARNED_FIRST_USE_SKIP, LEARNED_TABLE_LATE_SKIP])
        and evidence.get("modules_skipped") == []
        and type(evidence.get("pid_descendant_gaps", 0)) is int
        and evidence.get("pid_descendant_gaps", 0) >= 1
        and type(evidence.get("learned_staged_files", 0)) is int
        and evidence.get("learned_staged_files", 0) == 1
        and type(evidence.get("learned_event_loss", 0)) is int
        and evidence.get("learned_event_loss", 0) == 0
        and type(evidence.get("learned_cap_skipped", 0)) is int
        and evidence.get("learned_cap_skipped", 0) == 0
        and type(evidence.get("learned_proof_gaps", 0)) is int
        and evidence.get("learned_proof_gaps", 0) == 0)
    # One other file of the machine could not be examined. The provider under
    # test was mapped and hooked before the capture, and its owned counts are
    # still compared exactly below; more than one such file, a staged file or
    # any learning loss fails.
    ok_learned_refused = (
        (cell == "system" or cell in MT_SYSTEM_CELLS)
        and observation.get("status") == "lossy"
        and observation.get("causes") in (["skipped"], ["skipped", "pid_descendant_gaps"])
        and other_entries == [LEARNED_REFUSED_SKIP]
        and evidence.get("modules_skipped") == []
        and type(evidence.get("learned_proof_gaps")) is int
        and evidence["learned_proof_gaps"] == 1
        and all(type(evidence.get(key, 0)) is int and evidence.get(key, 0) == 0
                for key in ("learned_staged_files", "learned_event_loss", "learned_cap_skipped")))
    # No R1 arm (v0.7.2 retire-window lane, audits F1/H1): a
    # proof-backed exit that leaves zero mappers files no coverage
    # retirement, so mt-system reads exact again. A capture that still
    # carries the R1 row lost coverage while a mapper could call, and
    # fails at the gap gate like any other loss, strict and relaxed.
    # No R1-plus-exit composition either: the folded row beside the
    # fixed R1 disclosure carries the same unproven exit claim, so the
    # pair fails closed like the lone row, strict and relaxed alike.
    # Ambient-burst lane, evidence-only: count cover is not proof, so
    # the census join annotates the failure detail below and never
    # accepts a cell (a real gap-for-gap join needs per-gap identity
    # the product does not publish). Only the lone shape (single cause,
    # no skips) computes the note; exact cells never parse the census,
    # relaxed mode never needs it, and a corrupt census still fails
    # closed. An over-join is noted, never raised: a walk-listed login
    # bash is no product gap, so the join can honestly exceed the gaps
    # on a cell the lone arm still passes.
    burst_note = None
    if (census_text is not None and not relaxed
            and (cell == "system" or cell in MT_SYSTEM_CELLS)
            and observation.get("status") == "lossy"
            and observation.get("causes") == ["pid_descendant_gaps"]):
        children = []
        for line in ledger_text.splitlines():
            match = re.fullmatch(r"CHILD pid=([0-9]+)", line)
            if match is not None:
                children.append(int(match[1]))
        scheduling = evidence.get("scheduling", {})
        phase = scheduling.get("phase_mono_ns", {}) if isinstance(scheduling, dict) else {}
        if not isinstance(phase, dict):
            phase = {}
        ambient_joined, w_obs, o_obs, h_obs, u_obs = census_burst_accounting(
            census_text, launched_pid=receipt.get("launched_pid"),
            workload_children=children,
            loop_start=phase.get("loop_start_mono_ns"),
            loop_end=phase.get("loop_end_mono_ns"))
        gaps = evidence.get("pid_descendant_gaps", 0)
        burst_note = ("census: pid_descendant_gaps=%s ambient_proven=%d "
                      "workload_unproven=%s workload_tree_exits_observed=%d "
                      "observer_tree_exits_observed=%d harness_tree_exits_observed=%d "
                      "unknown_ancestry_exits_observed=%d"
                      % (gaps, ambient_joined,
                         gaps - ambient_joined if type(gaps) is int else "?",
                         w_obs, o_obs, h_obs, u_obs))
        if type(gaps) is int and ambient_joined > gaps:
            burst_note += ("; over-join: ambient_proven=%d exceeds "
                           "pid_descendant_gaps=%d" % (ambient_joined, gaps))
    # Rocky F1 carve-out (controller ruling fix1): the exact
    # fanotify-unavailable shape opens the gap gate below when the
    # rocky leg passes --allow-rocky-f1-gap; every later check still
    # runs, and the end of judge() files the typed record instead of
    # passing. Any other shape, or the shape without the flag, gates
    # exactly as before.
    rocky_f1 = (rocky_f1_gap_signature(evidence, cell)
                if allow_rocky_f1_gap is True else None)
    if rocky_f1 is None:
        if relaxed:
            ok_noise = (observation.get("status") == "lossy" and
                        observation.get("causes") == ["pid_descendant_gaps"])
            ok_skip_family = (
                cell in MT_SYSTEM_CELLS
                and observation.get("status") == "lossy"
                and isinstance(observation.get("causes"), list)
                and isinstance(skip_entries, list)
                and "skipped" in observation["causes"]
                and set(observation["causes"]) <= {"skipped", "pid_descendant_gaps"}
                and ok_metrics_row
                and all(is_disclosable(skip, mode) or
                        (isinstance(skip, dict) and skip.get("reason") == NULL_POINTER_REASON)
                        for skip in stripped))
            # No ok_multi_skip here: the multi-skip verdict is strict-only
            # (relaxed mode never parses the census), and ok_skip_family
            # above already subsumes its shape.
            require(ok_exact or ok_noise or ok_skip_family or ok_ambient or ok_quiet
                    or ok_loader_quiet or ok_learned_first_use or ok_learned_refused,
                    "lossy or unknown observation gap class")
        elif gap66:
            ok_gap = (observation.get("status") == "lossy" and
                      observation.get("causes") == ["skipped"] and
                      is_one_disclosable(evidence.get("skipped"), mode))
            require(ok_exact or ok_gap or ok_ambient or ok_partial_exact or ok_ki47_burst,
                    "lossy or unknown observation gap class")
        elif scope in ("system", "cgroup"):
            gap_detail = "lossy or unknown observation gap class"
            if burst_note is not None:
                gap_detail += "; " + burst_note
            if cell == "metrics-cgroup":
                # KI-38 pin: this cell accepts ONLY the fork arm above;
                # ok_exact and the ambient arms no longer pass it.
                require(ok_cgroup_fork, gap_detail)
            else:
                require(ok_exact or ok_ambient or ok_quiet or ok_lone_gap
                        or ok_loader_quiet or ok_learned_first_use or ok_learned_refused
                        or ok_multi_skip
                        or ok_partial_exact or ok_ki47_burst or ok_ki33_fork,
                        gap_detail)
        else:
            require(ok_exact, "lossy or unknown observation gap class")
    if cell in MT_SYSTEM_CELLS:
        # Retire-window lane (audits F1/G1), typed: the workload's
        # proven exits leave zero mappers, so no counting coverage may
        # retire with possible loss, and an exact observation must
        # carry an exact terminal verdict in the profile and metrics
        # modes (the v3 and v3-metrics schemas share these keys; trace
        # cells return earlier and carry the same slots check in
        # trace_judge).
        retired = evidence.get("coverage_retired_slots")
        require(type(retired) is int and retired == 0,
                "counting coverage retired mid-capture: coverage_retired_slots=%r" % (retired,))
        if ok_exact:
            verdict = (evidence.get("completeness"), evidence.get("verdict_detail"))
            require(verdict in {("COMPLETE", "clean_proven"), ("PARTIAL", "attribution_only")},
                    "exact observation without an exact terminal verdict: %r" % (verdict,))
    kernel = evidence.get("kernel_control", {})
    require(kernel.get("capture_halted") is False and kernel.get("owner_poison") == [] and
            kernel.get("root_affiliation_failures") == [], "kernel capture halted or unknown")
    for key in ("owner_admission_failures", "identity_unavailable"):
        require(type(kernel.get(key)) is int and kernel[key] == 0, "kernel loss or unknown " + key)
    VERDICT["exact_attach_backend"](
        evidence.get("attach_backend"),
        evidence.get("attach_mechanisms") if mode == "profile" else None,
        report)
    terminal(evidence, profile=mode == "profile")
    # Past the gap gate above, an accepted ambient shape is exactly
    # ok_ambient, ok_quiet, ok_lone_gap, ok_loader_quiet,
    # ok_learned_first_use, ok_learned_refused or ok_multi_skip, an accepted
    # partial-exact shape is exactly ok_partial_exact (never
    # ambient), and an accepted cgroup-fork shape is exactly
    # ok_cgroup_fork on metrics-cgroup: any other cause set failed
    # already, so the flags (not re-spelled causes) decide the
    # qualification. Both lanes carry the gap keys (v0.7.2 metrics
    # disclosure); profile-cgroup/run cells must read 0.
    ambient = (not relaxed and (ok_ambient or ok_quiet or ok_lone_gap or ok_loader_quiet
                               or ok_learned_first_use or ok_learned_refused or ok_multi_skip))
    partial_exact = (not relaxed and ok_partial_exact)
    cgroup_fork_partial = (cell == "metrics-cgroup" and ok_cgroup_fork)
    ki47_burst = (not relaxed and ok_ki47_burst)
    ki33_fork = (not relaxed and ok_ki33_fork)
    if (relaxed or ambient or partial_exact or ki47_burst) and evidence.get("pid_descendant_gaps", 0) > 0:
        # The pre-terminal observation pin plus terminal consistency already
        # prove the single observation class: any nonzero multi_rebuild_gaps
        # or other loss would have failed above, and PARTIAL/concrete_gap
        # follow necessarily. Attribution and semantics gaps are not gated
        # by the system counts cell -- strict mode discloses them via
        # PARTIAL without failing -- so relaxed mode must accept them too;
        # otherwise it would be stricter than strict. The only added ruling
        # requirement is the provider-subject check below. Hints are never
        # required; when present they must not place a gap subject in the
        # watched provider set. The strict ambient gap carries the same
        # check: a provider-linked subject is not ambient noise. The
        # partial-exact gap keeps the check the lone arm had: a
        # provider-linked subject is possible real loss, honestly
        # refused even beside exact counts.
        hints = evidence.get("gap_exe_hints")
        if hints is not None:
            if ambient:
                subject = "ambient gap subject"
            elif relaxed:
                subject = "runner noise subject"
            elif ki47_burst:
                subject = "known-failing gap subject"
            else:
                subject = "partial gap subject"
            require(hints.get("links_provider", 0) == 0,
                    subject + " links the watched provider")
    if cell in RUN_CELLS:
        run_judge(evidence)
    if cell.startswith("select-endpoint-"):
        select_judge(evidence, cell, expected)
    rows, uncertainty = owned_counts(report, evidence, receipt, physical, expected, errinfo)
    if cell in COUNTER_MODES:
        counter_judge(evidence, rows, cell)
    if uncertainty:
        if ki33_fork:
            # The fork record needs proven counts: unattributable
            # evidence fails outright, never files, and its detail
            # never names the gap class.
            raise EvidenceError(
                "profile-cgroup fork gap with unattributable owned counts: "
                + "; ".join(dict.fromkeys(uncertainty)))
        raise Nonqualifying("; ".join(dict.fromkeys(uncertainty)))
    if ki47_burst:
        gaps = evidence.get("pid_descendant_gaps", 0)
        admitted = evidence.get("pid_descendant_gaps_admitted", 0)
        raise KnownFailing(
            ki47_signature,
            "KNOWN-FAILING (KI-47): owned physical-provider counts match independent "
            "successful ledger; disclosed PARTIAL burst gap: "
            f"pid_descendant_gaps={gaps}; pid_descendant_gaps_admitted={admitted}; "
            "skipped=[metrics short-lived scope]; "
            "per-caller attribution is not established")
    if ki33_fork:
        # The gap gate above opened for the exact fork shape only, so
        # every later check (retirement, kernel control, terminal
        # authority, provider admission, functions, exact owned
        # counts, certain ownership) already ran and passed; this
        # record files the known gap instead of passing. Any later
        # failure raised above and never reaches here.
        gaps = evidence.get("pid_descendant_gaps", 0)
        admitted = evidence.get("pid_descendant_gaps_admitted", 0)
        raise KnownFailing(
            ki33_signature,
            "KNOWN-FAILING (KI-33): owned physical-provider counts match independent "
            "successful ledger; disclosed PARTIAL fork gap: "
            f"pid_descendant_gaps={gaps}; pid_descendant_gaps_admitted={admitted}; "
            "skipped=[]; "
            "per-caller attribution is not established")
    if rocky_f1 is not None:
        # The gap gate above opened for the exact F1 shape only, so
        # every later check (retirement, kernel control, terminal
        # authority, provider admission, functions, exact owned
        # counts) already ran and passed; this record files the known
        # gap instead of passing. Any later failure raised above and
        # never reaches here.
        raise KnownFailing(
            rocky_f1,
            "KNOWN-GAP (rocky-f1): file learning unavailable on the capture; "
            "the exact learned-provider-file row with lossy/skipped observation; "
            "retirement, kernel control, terminal authority, provider admission, "
            "functions and owned counts all pass")
    if cell == "sigint":
        require(evidence.get("drain_proven") is True, "SIGINT terminal drain unproven")
    if cell == "verdict-pid":
        require(evidence.get("completeness") in {"COMPLETE", "PARTIAL"} and
                evidence.get("verdict_detail") in {"clean_proven", "attribution_only", "clean_but_unproven"},
                "missing or inconsistent clean capture verdict")
        require((evidence["completeness"] == "COMPLETE") == (evidence["verdict_detail"] == "clean_proven"),
                "completeness conflicts with terminal verdict")
        return "verdict-consistency", "clean owned target verdict is consistent"
    if cell == "names-pid":
        return "semantic-names", "six independent physical targets carry expected semantic names"
    if relaxed:
        gaps = evidence.get("pid_descendant_gaps", 0)
        skips = sum(1 for skip in evidence.get("skipped", [])
                    if is_disclosable(skip, mode))
        if cell in MT_SYSTEM_CELLS or skips > 0:
            noise = (f"pid_descendant_gaps={gaps}; discovery_skips={skips}")
        else:
            noise = f"pid_descendant_gaps={gaps}"
        if ok_learned_first_use:
            # The summary names what qualified: the fixed first-use
            # disclosure row plus its staged-file count, so a reader
            # need not open the evidence to see the oracle authorized
            # earlier unobserved calls for a staged provider.
            rows = sum(1 for skip in skip_entries
                       if skip == LEARNED_FIRST_USE_SKIP)
            staged = evidence.get("learned_staged_files", 0)
            noise += f"; learned_first_use={rows}; learned_staged_files={staged}"
        if ok_learned_refused:
            noise += "; learned_refused=1"
        if late_programs:
            noise += f"; late_programs={sum(skip['programs'] for skip in late_programs)}"
        if gaps > 0 or skips > 0 or late_programs:
            return "owned-provider-counts-with-runner-noise", (
                "owned physical-provider counts match independent successful ledger; "
                f"disclosed runner noise: {noise}; "
                "per-caller attribution is not established")
        return "owned-provider-counts", (
            "owned physical-provider counts match independent successful ledger; "
            f"disclosed runner noise: {noise}; "
            "per-caller attribution is not established")
    if (gap66 and observation.get("causes") == ["skipped"]
            and is_one_disclosable(skip_entries, mode)):
        return "owned-provider-counts-with-66-discovery-gap", (
            "owned physical-provider counts match independent successful ledger; "
            f"disclosed 6.6 discovery gap: {DISCLOSABLE_DISCOVERY_SKIP['name']}/"
            f"{DISCLOSABLE_DISCOVERY_SKIP['reason']}; "
            "per-caller attribution is not established")
    if partial_exact:
        gaps = evidence.get("pid_descendant_gaps", 0)
        admitted = evidence.get("pid_descendant_gaps_admitted", 0)
        return "owned-provider-counts-with-partial-verdict", (
            "owned physical-provider counts match independent successful ledger; "
            f"disclosed PARTIAL gap: pid_descendant_gaps={gaps}; "
            f"pid_descendant_gaps_admitted={admitted}; "
            "skipped=[metrics short-lived scope]; "
            "per-caller attribution is not established")
    if cgroup_fork_partial:
        gaps = evidence.get("pid_descendant_gaps", 0)
        admitted = evidence.get("pid_descendant_gaps_admitted", 0)
        return "owned-provider-counts-with-partial-verdict", (
            "owned physical-provider counts match independent successful ledger; "
            f"disclosed PARTIAL fork gap: pid_descendant_gaps={gaps}; "
            f"pid_descendant_gaps_admitted={admitted}; "
            "skipped=[]; "
            "per-caller attribution is not established")
    if ambient:
        gaps = evidence.get("pid_descendant_gaps", 0)
        skips = sum(1 for skip in evidence.get("skipped", [])
                    if is_disclosable(skip, mode))
        first_use = ""
        if ok_learned_first_use:
            rows = sum(1 for skip in skip_entries
                       if skip == LEARNED_FIRST_USE_SKIP)
            staged = evidence.get("learned_staged_files", 0)
            first_use = (f"learned_first_use={rows}; "
                         f"learned_staged_files={staged}; ")
        if ok_learned_refused:
            first_use = "learned_refused=1; "
        if late_programs:
            first_use += f"late_programs={sum(skip['programs'] for skip in late_programs)}; "
        multi = ""
        if ok_multi_skip:
            multi = (f"multi_skip_bound extra={multi_skip_extra} "
                     f"ambient={multi_skip_ambient}; ")
        return "owned-provider-counts-with-ambient-gap", (
            "owned physical-provider counts match independent successful ledger; "
            f"disclosed honest ambient gap: pid_descendant_gaps={gaps}; discovery_skips={skips}; {first_use}{multi}"
            "per-caller attribution is not established")
    return "owned-provider-counts", ("owned physical-provider counts match independent successful ledger; "
                                     "per-caller attribution is not established")


def keeps_hooked_file(btf):
    """Whether this kernel (its BTF) remembers the file of a multi-uprobe hook.
    Up to Linux 6.11, and in RHEL 9, it looks the path up again when the hook
    leaves. After a container's change that is another file, and the kernel
    faults."""
    magic, _, _, header, type_off, type_len, str_off, str_len = struct.unpack_from("=HBBIIIII", btf)
    require(magic == 0xEB9F, "not BTF of this machine")
    strings = btf[header + str_off:header + str_off + str_len]

    def name(at):
        return strings[at:strings.index(b"\0", at)]
    at, end = header + type_off, header + type_off + type_len
    # Bytes after each kind's common part: fixed, and for each of its members.
    fixed = {1: 4, 3: 12, 14: 4, 17: 4}
    each = {4: 12, 5: 12, 6: 8, 13: 8, 15: 12, 19: 12}
    while at < end:
        own, info, _ = struct.unpack_from("=III", btf, at)
        kind, count = info >> 24 & 0x1F, info & 0xFFFF
        require(1 <= kind <= 19, f"BTF kind {kind}")
        at += 12
        if kind == 4 and name(own) == b"bpf_uprobe":
            members = (struct.unpack_from("=I", btf, at + 12 * one)[0] for one in range(count))
            return b"uprobe" in map(name, members)
        at += fixed.get(kind, 0) + each.get(kind, 0) * count
    return False


def one_file_identity_ledger(text, tag):
    """The one complete ledger of a workload log: (pid, {function: attempts})."""
    rows = [parse(line[7:]) for line in text.splitlines() if line.startswith("LEDGER ")]
    require(len(rows) == 1 and rows[0].get("complete") is True, tag + ": no complete ledger")
    ledger = rows[0]
    return ledger["pid"], {name: row["attempts"] for name, row in
                           zip(NAMES, ledger["functions"])}


def one_file_identity_function_rows(report):
    """Per-function loop calls of a profile/run/metrics report."""
    got = dict.fromkeys(NAMES, 0)
    for row in report["functions"]:
        for name in set(row["names"]) & set(NAMES):
            got[name] += row["calls"]
    return got


def one_file_identity_judge(celldir):
    """One file under several names and numbers, watched by every command.

    Three shapes share one scene: two overlays over one lower file with a
    copy-up of new bytes between two programs (the R69 scene), one library
    in each of two btrfs subvolumes, one library under a bind mount. run
    watches each shape's programs alone; profile and metrics watch each
    shape alone in its cgroup; trace and inventory watch all shapes at
    once in one cgroup and attribute by pid/caller. Every ledgered call
    of the six loop functions must be in the rows, on every kernel.
    Returns what was counted and which rows of the one-file table each
    shape proves.
    """
    top = Path(celldir)
    facts = parse(read(top / "facts.json"))
    release = facts["kernel"]
    old_kernel = tuple(map(int, re.findall(r"\d+", release)[:2])) < (6, 8)
    detail = []
    # run, profile and metrics watch one shape each: exact per shape.
    # Workload logs are `<command>-<shape>.<prog>.wl`, reports `<command>-<shape>.json`.
    for command in ("run", "profile", "metrics"):
        for shape in ("s1", "s2", "s3"):
            want = dict.fromkeys(NAMES, 0)
            for wl in sorted(top.glob(f"{command}-{shape}.*.wl")):
                _, attempts = one_file_identity_ledger(read(wl), wl.name)
                for name in NAMES:
                    want[name] += attempts[name]
            require(any(want.values()), f"{command}-{shape}: no ledgered calls")
            report = parse(read(top / f"{command}-{shape}.json"))
            got = one_file_identity_function_rows(report)
            require(got == want, f"{command} {shape}: want {want}, got {got}")
        detail.append(f"{command} exact on s1/s2/s3")
    # Trace watches all shapes at once: exact per pid.
    trace_text = read(top / "trace.txt")
    trace_ledgers = {}
    for wl in sorted(top.glob("trace.*.wl")):
        pid, attempts = one_file_identity_ledger(read(wl), wl.name)
        trace_ledgers[pid] = attempts
    total = {name: sum(attempts[name] for attempts in trace_ledgers.values())
             for name in NAMES}
    trace_judge(trace_text, total, cell="one-file-identity")
    per_pid = {}
    setup_use = ""
    for line in trace_text.splitlines():
        if line.startswith("EVIDENCE "):
            obs = json.loads(line[len("EVIDENCE "):]).get("gap_classes", {}).get("observation", {})
            if obs.get("causes") == ["used_before_hooks"]:
                setup_use = " (pre-attach setup use admitted)"
            elif obs.get("causes") == ["skipped"]:
                setup_use = " (starved first scan admitted)"
        prefix = TRACE["CALL_PREFIX_RE"].match(line)
        if prefix is None:
            continue
        pid = re.search(r"(?:pid |PID )(\d+)", prefix.group(0))
        require(pid is not None, f"trace line without a pid: {line[:80]}")
        call = TRACE["CALL_LINE_RE"].match(prefix.group("body"))
        if call is None:
            continue
        if call.group(1) in NAMES:
            key = (int(pid.group(1)), call.group(1))
            per_pid[key] = per_pid.get(key, 0) + 1
    for pid, attempts in sorted(trace_ledgers.items()):
        for name in NAMES:
            require(per_pid.get((pid, name), 0) == attempts[name],
                    f"trace pid {pid}: {name} want {attempts[name]}, "
                    f"got {per_pid.get((pid, name), 0)}")
    detail.append("trace exact per pid" + setup_use)
    # Inventory watches all shapes at once: exact per caller, and each
    # caller maps one library, so exactly one module edge. A second
    # edge is the file admitted twice, even when every call landed on
    # the first (attribution luck is not a merge).
    inventory = parse(read(top / "inventory.json"))
    by_id = {row["id"]: row["pid"] for row in inventory["callers"]}
    seen = {}
    edges = {}
    for edge in inventory["edges"]:
        pid = by_id[edge["caller"]]
        seen[pid] = seen.get(pid, 0) + ((edge.get("entries") or {}).get("count") or 0)
        edges[pid] = edges.get(pid, 0) + 1
    for wl in sorted(top.glob("inventory.*.wl")):
        pid, attempts = one_file_identity_ledger(read(wl), wl.name)
        loop = sum(attempts.values())
        count = seen.get(pid, 0)
        require(loop == count, f"inventory pid {pid}: want {loop}, got {count}")
        require(edges.get(pid, 0) == 1,
                f"inventory pid {pid}: want 1 module edge, got {edges.get(pid, 0)}")
    detail.append("inventory exact per caller over one edge each")
    # Which table rows each shape proves, from the recorded facts.
    rows = ["two_overlays_one_lower", "copy_up_of_first"]
    rows.append("overlay_pre68" if old_kernel else "overlay_post68_agree")
    xino = facts.get("s1_xino", "")
    if "xino=on" in xino:
        rows.append("xino_on_composed_numbers")
    elif "xino=off" in xino:
        rows.append("xino_off_same_numbers")
    else:
        detail.append(f"s1 xino facts: {xino or 'not shown'} (no xino row claimed)")
    require(not facts["s2_ino_equal"],
            "btrfs shape needs different inode numbers (twins are refused, honestly)")
    if facts["s2_stat_maps_differ"]:
        rows.append("btrfs_stat_maps_split")
    else:
        detail.append("s2: stat agrees with maps (no stat/maps row claimed)")
    require(facts["s3_same_file"], "bind shape is not one file under two mounts")
    require(facts["s3_ids_differ"], "bind shape mounts share one mount id")
    rows.append("bind_mount_two_mount_ids")
    return "; ".join(detail) + "; proves " + ", ".join(rows)


def one_file_judge(scene, profile, inventory, old, new, release):
    """A container touched its library while both commands watched. Returns what
    they counted; every call of the loops must be in both reports. Before Linux
    6.8 inventory cannot read the file from before the change any more (KI-63):
    there it must name every call of the old program that it leaves out."""
    ledgers = {}
    for name, text in (("old", old), ("new", new)):
        rows = [parse(line[7:]) for line in text.splitlines() if line.startswith("LEDGER ")]
        require(len(rows) == 1 and rows[0].get("complete") is True, name + ": no complete ledger")
        ledgers[name] = rows[0]
    want = {name: sum(row["functions"][at]["attempts"] for row in ledgers.values())
            for at, name in enumerate(NAMES)}
    got = dict.fromkeys(NAMES, 0)
    for row in profile["functions"]:
        for name in set(row["names"]) & set(NAMES):
            got[name] += row["calls"]
    require(got == want, f"profile: want {want}, got {got}")
    pids = {row["id"]: row["pid"] for row in inventory["callers"]}
    seen, note = {}, ""
    for edge in inventory["edges"]:
        pid = pids[edge["caller"]]
        seen[pid] = seen.get(pid, 0) + ((edge.get("entries") or {}).get("count") or 0)
    # inventory lets a program go that has ended.
    for name in ("old", "new") if scene == "stays" else ("new",):
        loop = sum(row["attempts"] for row in ledgers[name]["functions"])
        count = seen.get(ledgers[name]["pid"], 0)
        # A program that starts while it is watched sets its session up as well.
        extra = 0 if name == "old" else 6
        if name == "old" and tuple(map(int, re.findall(r"\d+", release)[:2])) < (6, 8):
            left_out = sum(int(left) for gap in inventory["gaps"] for left in
                           re.findall(r"; up to (\d+) calls made after that", gap["reason"]))
            if left_out:
                note = (f"; {count} for the program with the file from before: up to Linux 6.7 inventory cannot "
                        f"read that file after the change, and its report names the {left_out} calls it left out")
            count += left_out
        require(loop <= count <= loop + extra, f"inventory, {name}: want {loop}, got {count}")
    return f"{want['C_Digest']} C_Digest calls in profile; inventory {sorted(seen.values())}{note}"


def main(argv=None):
    if argv is None and sys.argv[1:] == ["one-file-backend"]:
        try:
            keeps = keeps_hooked_file(Path("/sys/kernel/btf/vmlinux").read_bytes())
        except (EvidenceError, OSError, ValueError, IndexError, struct.error) as error:
            print(f"one-file-backend: {error}", file=sys.stderr)
            print("unknown")
            return 0
        print("auto" if keeps else "singles")
        return 0
    if argv is None and sys.argv[1:2] == ["one-file"]:
        scene, profile, inventory, old, new = sys.argv[2:]
        try:
            print(one_file_judge(scene, parse(read(Path(profile))), parse(read(Path(inventory))),
                                 read(Path(old)), read(Path(new)), os.uname().release))
        except (EvidenceError, OSError, ValueError, TypeError, KeyError, IndexError) as error:
            print(f"{type(error).__name__}: {error}")
            return 1
        return 0
    if argv is None and sys.argv[1:2] == ["one-file-identity"]:
        (celldir,) = sys.argv[2:]
        try:
            print(one_file_identity_judge(celldir))
        except (EvidenceError, OSError, ValueError, TypeError, KeyError, IndexError) as error:
            print(f"{type(error).__name__}: {error}")
            return 1
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("report", "ledger", "receipt", "cell"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--allow-pid-descendant-gaps", action="store_true",
                        help="CI-GAP-1: on the system cells (`system`, `mt-system`) only, disclose nonzero "
                             "pid_descendant_gaps as runner noise instead of failing; "
                             "ruling U1: on `mt-system` only, also disclose the named "
                             f"{{{DISCLOSABLE_DISCOVERY_SKIP['name']}, "
                             f"{DISCLOSABLE_DISCOVERY_SKIP['reason']}}} skips; "
                             "the 2026-11-09 ambient-gap ruling qualifies exactly that "
                             "skip family on every system-scope cell with or without this flag; "
                             "the quiet lone-skip half qualifies strict on system and cgroup scopes")
    parser.add_argument("--allow-66-discovery-gap", action="store_true",
                        help="flake-66: on select-endpoint-system only, disclose exactly one "
                             "redacted discovery skip as a 6.6 transient instead of failing")
    parser.add_argument("--allow-rocky-f1-gap", action="store_true",
                        help="rocky F1 carve-out: on the exact fanotify-unavailable shape "
                             "(system scope, profile mode, the single learned-unavailable "
                             "skip, lossy/skipped observation, no skipped modules, zero "
                             "descendant gaps, zeroed loss counters), open the gap gate, "
                             "run every later check, and file the typed rocky-f1 record "
                             "instead of passing; the rocky leg alone passes this flag, "
                             "and any other shape still fails")
    parser.add_argument("--census", default=None,
                        help="ambient-burst lane, evidence-only: on the system cells "
                             "(`system`, `mt-system`) only, append the harness-census "
                             "join accounting to the failure detail; never accepts a cell")
    parser.add_argument("--known-failing-sidecar", default=None,
                        help="write the typed known-failing signature here when a "
                             "KnownFailing files (KI-47 burst, rocky F1 gap); "
                             "no file otherwise")
    parser.add_argument("--run-id", default=None,
                        help="run binding: stamp the result row with this run id and "
                             "bind the known-failing sidecar to it, so a stale "
                             "sidecar from a reused output directory is refused")
    args = parser.parse_args(argv)
    result = {"cell": args.cell, "pass": False, "detail": "", "qualification": "failed"}
    if args.run_id is not None:
        result["run_id"] = args.run_id
    try:
        census_text = read(Path(args.census)) if args.census is not None else None
        qualification, detail = judge(read(Path(args.report)), read(Path(args.ledger)),
                                      parse(read(Path(args.receipt))), args.cell,
                                      allow_pid_descendant_gaps=args.allow_pid_descendant_gaps,
                                      allow_66_discovery_gap=args.allow_66_discovery_gap,
                                      allow_rocky_f1_gap=args.allow_rocky_f1_gap,
                                      census_text=census_text)
        result.update({"pass": True, "qualification": qualification, "detail": detail})
        code = 0
    except KnownFailing as error:
        if args.known_failing_sidecar is not None:
            if args.run_id is None:
                result["detail"] = ("KNOWN-FAILING sidecar needs --run-id: "
                                    "an unbound typed record is never written")
                print(json.dumps(result, sort_keys=True))
                return 1
            try:
                Path(args.known_failing_sidecar).write_text(
                    json.dumps({"cell": args.cell, "run_id": args.run_id,
                                "signature": error.signature}, sort_keys=True) + "\n",
                    encoding="utf-8")
            except OSError as write_error:
                result["detail"] = "KNOWN-FAILING sidecar unwritable: " + str(write_error)
                print(json.dumps(result, sort_keys=True))
                return 1
        result.update(qualification="expected-failure", detail=error.detail)
        code = 1
    except Nonqualifying as error:
        result.update(qualification="nonqualifying", detail=str(error))
        code = 2
    except (EvidenceError, OSError, ValueError, TypeError, KeyError, AttributeError, AssertionError) as error:
        result["detail"] = str(error)
        code = 1
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
