#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Exact evidence oracles shared by the canonical live capture lanes."""

import copy
import json
import os
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
sys.dont_write_bytecode = True
from _canary_emit import guarded_main
import splitsources


COUNTERS = (
    "event_loss",
    "start_insert_failures",
    "unmatched_returns",
    "rv_update_failures",
    "cgroup_scope_failures",
    "abi_refusals",
    "nest_untracked",
    "semantic_capture_failures",
    "unregistered_mechanisms",
    "unpublished_mechanisms",
    "template_tail_failures",
    "process_tracking_fallbacks",
    "process_tracking_failures",
    "process_tracking_evictions",
    "state_reconciliations",
    "session_cancel_ambiguities",
    "session_cancel_unknown_flags",
    "operation_state_imports",
    "auth_state_ambiguities",
    "async_target_failures",
    "async_orphans",
    "async_duplicates",
    "async_evictions",
    "fork_state_ambiguities",
    "semantic_state_drops",
    "mechanism_id_overflow",
    "semantic_history_drops",
    "pending_at_end",
    "malformed_records",
    "orphan_ops",
    "unmatched_closes",
    "shape_decode_failures",
    "shape_decode_total_failures",
    # Discovery gaps (schema v3). Every one of them forces PARTIAL. None of them
    # may be nonzero by accident: each lane below states the value it expects and
    # why, because "which sources described this provider" is now part of the
    # oracle, not a detail of how the lane was set up.
    "discovery_conflicts",
    "discovery_uncorroborated",
    "module_ambiguous",
    # Live-discovery losses (slice 1b-2, design §9.1). Each has exactly one
    # owner — the BPF counters or the one discovery-engine accumulator — and
    # each forces PARTIAL. None is derived from received record counts.
    "discovery_ring_loss",
    "discovery_state_failures",
    "discovery_read_failures",
    "discovery_truncated",
    "task_uprobe_link_losses",
    # Live counting cover retired mid-capture (one engine accumulator,
    # forces PARTIAL like every counter here).
    "coverage_retired_slots",
)

# v2-metrics is retained only for historical fixtures and compatibility reads;
# it predates the task-uprobe link-loss, ABI-refusal, semantic-history-drop,
# unpublished-mechanism, and untracked-nesting evidence added to v3.
HISTORICAL_METRICS_SCHEMA = "p11scope/observed-profile/v2-metrics"
HISTORICAL_COUNTERS = tuple(
    counter for counter in COUNTERS
    if counter
    not in {
        "abi_refusals",
        "task_uprobe_link_losses",
        "semantic_history_drops",
        "unpublished_mechanisms",
        "mechanism_id_overflow",
        "nest_untracked",
    }
)

# `evidence.loader_discovery` (design §9.2): finite, aggregate, and closed.
# Every key is always present, every value is an unsigned 64-bit count, and
# there is no second public copy of an internal counter or identity.
LOADER_TIMING_KEYS = (
    "qualified_pre_constructor",
    "known_pre_relocation",
    "unproven",
    "none",
    "pause_protected",
)
LOADER_DISCOVERY_GROUPS = {
    "strategies": ("debug_state_every_hit", "dlopen_return", "unavailable"),
    "dlopen_timing": LOADER_TIMING_KEYS,
    "initial_set_timing": LOADER_TIMING_KEYS,
    "initial_set_capture": ("eligible", "none", "pause_protected"),
}
LOADER_DISCOVERY_COUNTERS = ("hits", "state_read_failures")
# Optional counters: accepted when present, defaulted when absent so old
# reports verify under the old rule. `benign_hits` counts loader hits whose
# records resolved benignly (accepted, scan complete, no new provider, no
# suspicious close) or under pause proof; it never exceeds `hits`.
LOADER_DISCOVERY_OPTIONAL_COUNTERS = ("benign_hits",)
# Consumer-scheduling evidence (Task 3.1 repair): one nested object, closed
# keys, exact loss-split identities. The terminal drain bound is a source
# constant (events.rs TERMINAL_DRAIN_BOUND); pinning its value here forces
# the oracle and the producer to change together.
SCHEDULING_SINK_POLICY = "bounded-wait-drop"
SCHEDULING_TERMINAL_DRAIN_BOUND = 65536
SCHEDULING_U64_KEYS = (
    "drain_repolls",
    "drain_budget_exhaustions",
    "capture_event_loss",
    "detach_event_loss",
    "capture_discovery_loss",
    "detach_discovery_loss",
    "terminal_drain_bound",
    "sink_stall_ms",
    "sink_timeouts",
    "sink_dropped_bytes",
    "max_inter_drain_gap_ms",
    "discovery_deferrals",
    "stage_unknown_clock",
    "tail_publishes",
    "tail_skips",
)
SCHEDULING_KEYS = set(SCHEDULING_U64_KEYS) | {
    "terminal_drain_truncated", "sink_policy", "phase_ms",
    "phase_mono_ns", "stage_ms", "stage_invocations", "longest_op",
    "inter_drain_gap", "newcomer_queue", "resource",
}
# Phase 2 per-stage timing: the discovery batch split into leaf spans.
# Key order mirrors timing::StageKind::ALL on the producer side.
SCHEDULING_STAGE_KEYS = ("scan", "pin", "bind", "plan", "merge",
                         "projection", "attach", "drain", "cleanup")
SCHEDULING_LONGEST_OP_KEYS = ("stage", "op", "duration_ms")
SCHEDULING_GAP_KEYS = ("samples", "p50_ms", "p99_ms", "max_ms")
SCHEDULING_NEWCOMER_U64_KEYS = ("admitted", "admitted_unknown", "pending",
                                "dropped", "dropped_unknown", "marks_dropped")
SCHEDULING_NEWCOMER_NULLABLE_KEYS = ("max_admitted_age_ms",
                                     "mean_admitted_age_ms",
                                     "oldest_pending_age_ms",
                                     "max_dropped_age_ms")
SCHEDULING_RESOURCE_KEYS = ("samples", "max_rss_kb", "start", "readiness",
                            "end", "last_periodic")
SCHEDULING_RESOURCE_SAMPLE_KEYS = ("rss_kb", "utime_ms", "stime_ms",
                                   "read_bytes", "write_bytes")
SCHEDULING_PHASE_KEYS = ("discovery", "discovery_terminal", "drain",
                           "maps", "render", "detach")
# Authoritative observer phase stamps (T2, G-14): CLOCK_MONOTONIC ns or
# null when the phase was never reached, plus a closed loop-end reason.
SCHEDULING_PHASE_TS_KEYS = ("attach_mono_ns", "loop_start_mono_ns",
                            "loop_end_mono_ns", "loop_end_reason")
SCHEDULING_LOOP_END_REASONS = {"expiry", "operator_stop", "target_exit",
                               "limit_reached", "error", "unstarted"}
PAUSE_VALUES = ("none", "sigstop", "partial")
PAUSE_COUNTERS = (
    "pause_attempts",
    "pause_confirmed",
    "pause_partial",
    "pause_unavailable",
)
# A refused pause names why it did not hold: an operator stop landed
# while protection was active, or the protection could not be completed.
# Annotation beside the lattice, never a member of it.
PAUSE_REFUSALS = {"interrupted", "refused"}
DISCOVERY_LOSS_COUNTERS = (
    "discovery_ring_loss",
    "discovery_state_failures",
    "discovery_read_failures",
    "discovery_truncated",
)
MAX_MANIFEST_OBJECT_FALLBACKS = 512
MANIFEST_STALE_REASONS = {"open_stale", "identity_mismatch"}
ALLOWED_SOURCE_ARRAYS = (
    ["scan"],
    ["manifest"],
    ["prearm"],
    ["scan", "manifest"],
    ["scan", "prearm"],
    ["manifest", "prearm"],
    ["scan", "manifest", "prearm"],
)
ALLOWED_WATCH_STATES = {
    "pinned_unarmed",
    "armed",
    "armed_idle",
    "unavailable",
    "ended",
}
ALLOWED_WATCH_ENDS = {
    "attached",
    "scope_end",
    "stop",
    "object_changed",
    "health_loss",
    "scope_uncertain",
}
ALLOWED_UNOBSERVED_REASONS = {
    "pre_attach",
    "late_discovery",
    "mapped_unattached",
    "health_loss",
    "scope_uncertain",
    "coverage_retired",
}
# Residual 6.13 review: the watch/window shapes are closed. `since_ns` is
# always present (null until armed); `until_ns`/`ended_by` appear only when
# the end actually happened; `changed` is the object_changed bracket.
WATCH_KEYS = {"since_ns", "state", "until_ns", "ended_by", "changed"}
WATCH_CHANGED_KEYS = {"last_ok_ns", "detected_ns", "previous_ino"}
UNOBSERVED_WINDOW_KEYS = {"start_ns", "end_ns", "reason"}
FIRST_LOADED_BY_KEYS = {"exe", "exe_unknown_reason", "pre_attach_loads"}
LOADER_EXE_UNKNOWN_REASONS = {"loader exe link unreadable"}
ALLOWED_TABLE_SOURCES = {"scan", "manifest"}
ALLOWED_CORROBORATION = {
    "single_source",
    "agreed",
    "conflict",
    "scan_empty",
    "uncorroborated",
    "identity_mismatch",
    "object_fallback",
}
COMPARABLE_CORROBORATION = {"agreed", "conflict"}
U64_MAX = (1 << 64) - 1
U32_MAX = (1 << 32) - 1
U16_MAX = (1 << 16) - 1
PROFILE_SCHEMA = "p11scope/observed-profile/v3"
METRICS_SCHEMA = "p11scope/observed-profile/v3-metrics"
# SYSPLAN residual F-02: the terminal verdict split. `drain_proven` is the
# settlement latch (COMPLETE requires it set); `verdict_detail` says which
# terminal story `completeness` tells.
VERDICT_DETAILS = {"clean_proven", "clean_but_unproven", "attribution_only", "concrete_gap"}
# SG-T7B (owner ruling B): the terminal stop gate's outcome. Only a proven
# quiescence with no post-Q record may set `drain_proven`.
STOP_QUIESCENCE_KEYS = {"state", "post_q_events", "post_q_discovery"}
STOP_QUIESCENCE_STATES = {"not_reached", "proven", "unproven"}
# Review answer (a): the closed gap classes behind the verdict, published so
# the oracle can recompute `verdict_detail` from the counters instead of
# trusting it. The three gate inputs that used to be unserialized are
# published with them.
VERDICT_CLASS_KEYS = {
    "gap_classes", "semantic_unverified_slots", "unprotected_live_windows",
    "module_unresolved_slots",
}
GAP_CLASS_KEYS = {
    "observation", "attribution", "semantics", "open_calls", "settlement",
    "stdout_data_sink",
}
NULL_POINTER_REASON = "null pointer"
# SYSPLAN residual F-01: the only override flag durable evidence may name.
URETPROBE_OVERRIDE_FLAG = "--allow-uretprobe-on-confined-target"
# SYSPLAN residual F-26: capture-visible environment switches.
P11SCOPE_ENV_VARS = {
    "P11SCOPE_BROAD_ADMIT",
    "P11SCOPE_LOADER_ENV_SANITIZED",
    "P11SCOPE_DISABLE_FILE_LEARNING",
}
# SYSPLAN residual F-12: machine-readable lane discriminators.
PROFILE_LANE = "profile"
METRICS_LANE = "metrics"
SELECTION_KEYS = {
    "providers", "standard_exports", "inventory_surfaces", "tuples",
    "selection_truncated",
}
SELECTION_NAME_CLASSES = {"null", "exact_standard", "other", "unreadable"}
SELECTION_VERSION_CLASSES = {
    "null", "unreadable", "v2_40", "v3_0", "v3_1", "v3_2", "other",
}
SELECTION_AUTHORITIES = {"inventory", "selection_count_only", "none"}
SELECTION_COVERAGE = {
    "observed", "observed_uncovered", "absent_covered", "absent_uncovered",
}
STANDARD_EXPORT_STATUS = {
    "present", "outside_module", "legacy_absent", "required_absent", "unresolved",
}
ATTACH_MECHANISMS = {"per-offset", "uprobe-multi"}
# v0.7.2 metrics disclosure: only selection state stays profile-only.
# The gap, member-stop, rebuild and learned counts ride both lanes
# (the staged count reads zero in metrics: file learning never arms
# there; loss and cap counts can carry owned-run learning loss).
# Retained v0.7.1 metrics documents predate the shared keys.
PROFILE_ONLY_V3_FIELDS = {"interface_selection", "attach_mechanisms"}
METRICS_V3_FIELDS = {
    "pid_descendant_gaps", "multi_rebuild_gaps",
    "pid_descendant_gaps_admitted",
    "member_stop_attached", "member_stop_unattached",
    "learned_staged_files", "learned_event_loss", "learned_cap_skipped",
    "learned_proof_gaps",
}
PROFILE_V3_FIELDS = PROFILE_ONLY_V3_FIELDS | METRICS_V3_FIELDS
ATTACH_BACKEND_KEYS = {"selection", "fallback", "scope_filter"}
OBJECT_CAPTURE_KEYS = {"available", "reason"}
OBJECT_CAPTURE_REASONS = {None, "not_enabled"}
ATTACH_SELECTIONS = {"auto", "multi", "singles"}
SCOPE_FILTERS = {None, "kernel-pid+bpf", "perf-task+bpf"}
RESIDUAL_EVIDENCE_KEYS = {
    # F-02: settlement latch + terminal verdict detail.
    "drain_proven", "verdict_detail",
    # SG-T7B: the stop-gate outcome the latch is derived from.
    "stop_quiescence",
    # Review answer (a): the classes and gate inputs behind the verdict.
    *VERDICT_CLASS_KEYS,
    # F-01: durable uretprobe/hazard override (flag + reason), null when clean.
    "uretprobe_override",
    # F-15: handed-back orphan PID, null unless the run lane left it alive.
    "handoff_child_pid",
    # F-26: active values of every capture-visible P11SCOPE_* switch.
    "p11scope_env",
    # DR-K8S-1/2: which PID namespace numbers which PIDs.
    "pid_namespace",
}
PID_NAMESPACE_KEYS = {"observer", "kernel_pids", "proc_pids"}
PID_NAMESPACE_OBSERVERS = {"initial", "nested", "unknown"}
PID_NAMESPACE_PROC_PIDS = {"observer", "foreign"}
# Native kernel control state (OWNER_CTL / COOKIE_CTL / ROOT_CTL), read at
# every snapshot. Finite reason names and counters only; any gap forces PARTIAL.
KERNEL_CONTROL_KEYS = {
    "capture_halted", "owner_poison", "owner_admission_failures",
    "identity_unavailable", "identity_budget_exhausted",
    "root_affiliation_failures",
}
OWNER_POISON_REASONS = {
    "bad_control", "lookup_unknown", "bad_record", "delete_failed",
    "bookkeeping_failed", "refund_failed", "classifier_failed",
    "state_delete_failed", "start_key_mismatch", "start_count_mismatch",
    "start_row_missing", "directory_mismatch", "unknown",
}
ROOT_FAILURE_REASONS = {
    "bad_control", "capacity", "reserve_contention", "create_failed",
    "existing_child", "bad_cell", "exit_classifier", "exit_delete",
    "refund_failed", "unknown",
}
# C_GetInterface result flags publish only this finite class, never the word.
SELECTION_RESULT_FLAG_CLASSES = {"zero", "fork_safe", "other"}
COUNTER_COLLECTION_KEYS = {
    "mode", "generation", "read_window", "status", "health", "discontinuity", "failure",
}
COUNTER_COLLECTION_FAILURES = {
    "read_shape", "read_budget", "read_stats", "read_rvs", "read_health",
    "read_kernel_evidence", "bank_routing", "bank_quarantined", "topology",
    "mode", "generation_rollback", "limits", "saturated", "contended",
    "kernel_evidence", "fold_overflow", "regressed", "projection",
}
# A zero-snapshot terminal report names the read that never landed: the
# counter failure vocabulary, the two legacy read steps, or the
# untyped-collection fallback. Present only with the `snapshot_failure`
# observation cause and an empty `functions` array.
SNAPSHOT_FAILURES = COUNTER_COLLECTION_FAILURES | {
    "legacy_slots", "legacy_kernel", "unavailable",
}
# The additive per-bank gap object inside `counter_collection`: counts and
# finite flags only. Present only when the acquisition was partial.
BANK_GAPS_KEYS = {"failed_slots", "health_failed", "kernel_failed"}
# Per-ring cross-check accounts (schema v3 `ring_accounting`): each
# present ring carries produced/consumed/dropped, with still_queued and
# unexplained exactly when the queued remainder is measurable. A ring is
# absent when it has no counters in the build or mode (unknown, never
# zero); an empty object is the unknown account both rings share.
RING_ACCOUNT_REQUIRED = {"produced", "consumed", "dropped"}
RING_ACCOUNT_OPTIONAL = {"still_queued", "unexplained"}
RING_ACCOUNTING_RINGS = {"discovery", "events"}
# The additive legacy gap object beside `counter_collection`: counts and
# finite cell names only. Present only when the legacy read was partial.
LEGACY_COLLECTION_KEYS = {"unread_stats", "rv_failed", "unread_internal", "unknown_evidence"}
# Legacy unknown-evidence cell names in bit order, mirroring
# metrics::LEGACY_UNKNOWN_CELLS (the producer authority).
LEGACY_UNKNOWN_CELLS = (
    "ring_loss", "start_insert_failures", "unmatched_returns",
    "rv_update_failures", "cgroup_scope_failures",
    "semantic_capture_failures", "template_tail_failures",
    "unregistered_mechanisms", "abi_refusals",
    "owner", "cookie", "root",
    "nest_suppressed", "nest_untracked",
)
# 7.10b short-lived splits: the additive `gap_exe_hints` /
# `target_exec_hints` static-hint shape and the `gap_exit_mappings`
# kernel-observation shape (src/render.rs `static_hint_split_json` /
# `exit_mappings_split_json` are the producer authority; the label and
# scope constants live in src/discovery/elf_needed.rs). Present if and
# only if the capture armed the matching consumer; absent, never null,
# otherwise. The terminal trace EVIDENCE object carries them through
# `versioned_evidence` like the profile lane.
STATIC_HINT_SPLIT_KEYS = {
    "label", "scope", "links_provider", "links_pkcs11_loader",
    "no_static_link_within_scope", "unknown",
}
STATIC_HINT_LABEL = "STATIC HINT"
STATIC_HINT_SCOPE = (
    "D-transitive depth=2 objects<=32 edges<=128 exe-bytes<=1MiB "
    "capture-bytes<=64MiB names<=255B verdicts<=1024"
)
STATIC_HINT_COUNTS = (
    "links_provider", "links_pkcs11_loader",
    "no_static_link_within_scope", "unknown",
)
EXIT_MAPPINGS_SPLIT_KEYS = {"mapped", "unknown"}
# 6.15 endpoint selection: the additive `selected_detail` envelope the
# metrics composer adds beside --select-endpoint captures
# (src/metrics/selected_detail_driver.rs is the producer authority).
# Closed nested shape, finite vocabularies. The envelope never carries
# raw PID/TID (allowlist-v1): `original_pid` is not a permitted key
# anywhere below, and no nested field publishes process identity.
SELECTED_DETAIL_KEYS = {"selection", "events", "lineage", "aggregate", "detail"}
SELECTED_DETAIL_REQUIRED = {"events"}
SELECTED_DETAIL_SELECTION_KEYS = {"endpoint", "slot", "file_offset", "names", "refusal"}
SELECTED_DETAIL_SELECTION_REQUIRED = {"endpoint"}
# SelectedDriverRefusal::name: the promotion_* snake words, the adapter
# words (gate words plus endpoint/child/topology/window), and the two
# driver words. Every selection refusal is one of these, never a label.
SELECTED_DETAIL_GATE_WORDS = {
    "broad_not_counter", "broad_stopping", "child_shape", "not_published",
    "foreign", "changed", "quarantined", "budget",
}
SELECTED_DETAIL_ADAPTER_WORDS = SELECTED_DETAIL_GATE_WORDS | {
    "endpoint_unresolved", "child_foreign_slot", "broad_plan_topology",
    "window_active",
}
SELECTED_DETAIL_SELECTION_REFUSALS = {
    "promotion_disabled", "promotion_busy", "promotion_duplicate",
    "promotion_already_detailed", "promotion_exhausted",
    "promotion_foreign_capture", "promotion_stale_view",
    "promotion_unknown_caller", "promotion_caller_retired",
    "promotion_caller_changed", "promotion_provider_changed",
    "promotion_provider_unloaded", "promotion_manifest_unavailable",
    "promotion_endpoint_ambiguous", "promotion_endpoint_dependency",
    "promotion_scope_ended", "promotion_scope_unsupported",
    "promotion_preparation_failed", "promotion_activation_failed",
    "promotion_capacity",
    *SELECTED_DETAIL_ADAPTER_WORDS,
    "endpoint_unknown", "bundle_unavailable",
}
# DetailWindowEvent::name: the seq-shaped window rows. `close_refused`
# has its own row shape (view/endpoint_offset/refusal, no seq) from
# render_close_refused_row; the other six share the window-event shape.
SELECTED_DETAIL_WINDOW_EVENTS = {
    "reserved", "bound", "cas_won", "cas_refused", "closed",
    "cancelled_unactivated",
}
SELECTED_DETAIL_WINDOW_ROW_KEYS = {"event", "request", "caller", "provider", "seq"}
SELECTED_DETAIL_CLOSE_REFUSED_KEYS = {
    "event", "request", "caller", "provider", "view", "endpoint_offset",
    "refusal",
}
SELECTED_DETAIL_RESERVE_REFUSED_KEYS = {
    "event", "request", "caller", "provider", "refusal", "seq",
}
SELECTED_DETAIL_START_REFUSED_KEYS = {
    "event", "request", "caller", "provider", "reason",
}
# PromotionRefusal::label / PromotionEnd::label: the human reason words
# the outcome and start-refused rows carry (distinct from the snake
# refusal words the selection record carries).
SELECTED_DETAIL_REFUSAL_LABELS = {
    "control disabled", "another promotion is outstanding",
    "same pair already requested", "pair already detailed",
    "request serials exhausted", "foreign capture", "view expired",
    "unknown caller", "caller retired", "caller identity changed",
    "provider changed", "provider unloaded", "no manifest permission",
    "ambiguous endpoints", "dependency endpoints outside closure",
    "parent scope ended", "parent scope unsupported", "preparation failed",
    "activation failed", "install capacity unavailable",
}
SELECTED_DETAIL_END_LABELS = {
    "cancelled by operator", "run stopped", "lane closed",
}
SELECTED_DETAIL_OUTCOMES = {"refused", "ended", "active"}
SELECTED_DETAIL_LINEAGE_KEYS = {
    "request", "caller", "provider", "view", "endpoint_offset",
    "broad_original_index", "broad_generation", "detail_generation",
    "broad_read_seq_before", "broad_read_seq_after",
    "broad_mark_before", "broad_mark_after", "drift", "after_read",
}
SELECTED_DETAIL_MARK_KEYS = {
    "seq", "generation", "indices", "bank_ids", "transaction",
}
SELECTED_DETAIL_DRIFT_KINDS = {"generation", "indices", "bank_ids", "transaction"}
# CloseBracketVerdict rendering: matched, unavailable, or the first
# mismatch (after_bracket_mismatch plus the collector "rejected").
SELECTED_DETAIL_AFTER_READS = {
    "matched", "unavailable", "mismatched:generation", "mismatched:mode",
    "mismatched:read_failed", "mismatched:health", "mismatched:kernel",
    "mismatched:rows", "mismatched:rejected",
}
SELECTED_DETAIL_AGGREGATE_KEYS = {
    "scope", "unit", "mode", "seq_before", "seq_after", "mode_mixed",
    "rows",
}
SELECTED_DETAIL_DETAIL_KEYS = {
    "scope", "unit", "mode", "detail_generation", "mode_mixed", "rows",
}
SELECTED_DETAIL_MODES = {"counts", "timestamps", "latency"}
SELECTED_DETAIL_ROW_BASE_KEYS = {
    "slot", "object", "file_offset", "entered", "returned", "errors",
    "rv_counts",
}
SELECTED_DETAIL_LATENCY_BUCKETS = 32
# --exclude-module reporting (additive, present only when the flag is
# passed; omitted when empty): excluded_modules lists one row per
# distinct excluded file, unmatched_excludes lists inputs that matched
# nothing. Producer: src/render.rs DiscoveryEvidence (flattened into
# evidence); schema: docs/schema/observed-profile-v3.schema.json. Never
# feeds verdicts or completeness (a declared choice, not a loss).
EXCLUDED_MODULE_KEYS = {"path", "dev", "ino", "processes"}
FIRST_ATTACH_POINT_KEYS = {"file_offset", "began_ns", "attached_ns"}
BASE_EVIDENCE_KEYS = set(COUNTERS) | {
    "kernel_control", "attach_backend", "object_capture",
    "authority", "discovery", "manifest_object_fallbacks", "modules_skipped",
    "scan_unavailable", "scan_ms", "table_entries", "slots", "active_slots",
    "attached_probes",
    "attach_failures", "aliased", "skipped", "in_flight_at_end", "surfaces",
    "vendor_interfaces", "interface_list", "attach_gap_ms", "pause",
    *PAUSE_COUNTERS,
    # Subset annotation, not a lattice member: each retirement is already
    # one counted pause_partial. Kept out of PAUSE_COUNTERS on purpose.
    "pause_engine_incomplete_retirements",
    "loader_discovery", "templates_truncated", "provider_changed",
    "scheduling",
    "ring_accounting",
    "completeness",
    *RESIDUAL_EVIDENCE_KEYS,
    # Informational, not a COUNTER: spilling heuristic lookalikes past the
    # per-object cap is correct admission, not a coverage gap, so it never
    # forces PARTIAL and needs no lane allowance or mutation.
    "discovery_uncorroborated_candidates",
    # Informational, not a COUNTER: same-object nested entries folded
    # once at their outer call. Suppression is the designed exact
    # count, not a coverage gap, so it never forces PARTIAL and needs
    # no lane allowance; the per-slot internal counts behind
    # --count-internal-calls are the same firings broken down by slot.
    "nest_suppressed",
    # Informational, not a COUNTER: the enforced per-capture
    # semantic-state key budget. A limit, not a refusal count, so it
    # never forces PARTIAL on its own.
    "semantic_key_budget",
    # Informational, not a COUNTER: mechanism values read through
    # standard-layout-only slots that fell outside the registered
    # CKM_* registry and were counted without their number (ruling
    # 2026-11-11 clause 2). Withholding an unconfirmed number is the
    # designed disclosure, not a coverage gap, so it never forces
    # PARTIAL and needs no lane allowance.
    "unregistered_standard_layout_mechanisms",
}
TRACE_TERMINAL_KEYS = {
    "privacy_mode", "capture_aborted", "final_drain", "counters_available",
    "trace_truncated",
}

# The version-matrix provider, seen two ways. Both are measured, both are exact.
#
# MANIFEST-ONLY — the workload dlopens the provider only *after* the observer
# attaches (every induced-gap lane, and every lane whose target is released by a
# go-file). This slice scans once, at attach time, so the scan finds nothing in
# scope: the manifest is the only source, and it is `uncorroborated` because
# nothing was there to confirm it. Thirteen surfaces, 1056 entries: the
# acquired 4.0-labelled interface retains its known common 68-entry prefix.
#
# The thirteen manifest surfaces are DERIVED from the fixture's own interface
# definitions, not a bare (walk, count) pin. MATRIX_FIXTURE_TABLES and
# MATRIX_FIXTURE_INTERFACES transcribe the canary build of
# crates/discover/tests/fixture/version_matrix.c (MATRIX_INTERFACES=1,
# SINGLE_INTERFACE=0, default 2.40 legacy, unflagged anonymous page-edge
# name); derive_matrix_manifest_records() applies the producer's own rules
# (pkcs11_abi::select version selection, discover.rs interface_records
# classification, corroborates_standard, force_prefix on the corroborated
# path, provider-scoped read_name). The self-test parses the fixture file
# and asserts the transcription is exact, so fixture drift fails loudly
# there. Interface[9] ("Vendor Pretend" over the anchorless tbad) never
# corroborates: it is asserted absent from surfaces as a negative and
# counted once in vendor_interfaces instead.
MATRIX_FIXTURE_PATH = "crates/discover/tests/fixture/version_matrix.c"
# Fixture table key -> (major, minor, getter anchors, shares legacy words).
# t240 fills from the same stubs[] array as legacy, so a (2,40) snapshot of
# either equals the legacy_240 comparison row in corroborates_standard.
MATRIX_FIXTURE_TABLES = {
    "legacy": (2, 40, False, True),
    "t240": (2, 40, False, True),
    "t30": (3, 0, True, False),
    "t31": (3, 1, True, False),
    "t32": (3, 2, True, False),
    "tfuture": (3, 9, True, False),
    "tunknown": (4, 0, True, False),
    "tbad": (3, 2, False, False),
}
# The canary build's C_GetInterfaceList rows in fixture order: (name kind,
# table key or None for a null function list). "boundary_name" is the
# page-edge name in an anonymous mapping, refused under provider-scoped
# read_name in the unflagged canary build (so interface[12] corroborates
# instead of reading exact).
MATRIX_FIXTURE_INTERFACES = (
    ("exact", "t240"),  # [0]
    ("exact", "t30"),  # [1]
    ("exact", "t31"),  # [2]
    ("exact", "t32"),  # [3]
    ("exact", "tfuture"),  # [4]
    ("exact", "tunknown"),  # [5]
    ("alternate", "t32"),  # [6]
    ("null", "t30"),  # [7]
    ("bad_ptr", "t31"),  # [8]
    ("deceptive", "tbad"),  # [9] vendor-only, never a surface
    ("alternate", "legacy"),  # [10]
    ("exact", None),  # [11] null table
    ("boundary_name", "t32"),  # [12]
)


def _matrix_select_standard(version):
    """Mirror of pkcs11_abi::select(StandardInterface): (walk, functions).

    Returns None for a refused layout (unknown 2.x minor, unknown major).
    """
    major, minor = version
    if (major, minor) == (2, 40):
        return ("full", 68)
    if major == 2:
        return None
    if (major, minor) in ((3, 0), (3, 1)):
        return ("full", 92)
    if (major, minor) == (3, 2):
        return ("full", 104)
    if major == 3:
        return ("known_prefix", 104)
    return None


def derive_matrix_manifest_records():
    """The thirteen typed manifest surface records plus the vendor count.

    Each record is (source, walk, acquisition, functions) with the exact
    source label the producer renders (plan.rs source_label). Only an
    exact "PKCS 11" name read inside a provider mapping classifies exact;
    every other corroborated interface takes corroborated_standard_prefix
    with force_prefix (Full downgraded to KnownPrefix).

    Runs at import time, before require() is defined, so the transcription
    sanity checks raise explicitly (-O safe, unlike assert).
    """
    records = []
    # The legacy surface via C_GetFunctionList: Legacy provenance 2.40
    # selects the exact 68-slot walk.
    records.append(("legacy_function_list", "full", "ok", 68))
    vendor = 0
    for index, (name, table) in enumerate(MATRIX_FIXTURE_INTERFACES):
        if table is None:
            if name != "exact":
                raise AssertionError(
                    f"matrix interface[{index}]: only the exact row has a null table"
                )
            records.append(
                (f"interface[{index}] exact_standard", "not_walked", "ok", 0)
            )
            continue
        major, minor, anchors, shares_legacy = MATRIX_FIXTURE_TABLES[table]
        if name == "exact":
            selected = _matrix_select_standard((major, minor))
            if selected is None:
                # A refused layout keeps the known common 68-entry prefix
                # (inventory_tables fallback).
                records.append(
                    (
                        f"interface[{index}] exact_standard",
                        "known_prefix",
                        "ok",
                        68,
                    )
                )
            else:
                walk, functions = selected
                records.append(
                    (
                        f"interface[{index}] exact_standard",
                        walk,
                        "ok",
                        functions,
                    )
                )
            continue
        if (major, minor) == (2, 40):
            corroborated = shares_legacy
        elif major == 3:
            corroborated = anchors
        else:
            corroborated = False
        if not corroborated:
            vendor += 1
            continue
        selected = _matrix_select_standard((major, minor))
        # No selects-nothing assert: corroborated means (2,40) or major 3,
        # and the selector returns None only outside those, so a
        # corroborated layout always selects.
        walk, functions = selected
        if walk == "full":
            walk = "known_prefix"
        records.append(
            (
                f"interface[{index}] corroborated_standard_prefix",
                walk,
                "ok",
                functions,
            )
        )
    if vendor != 1:
        raise AssertionError(f"matrix fixture vendor rows: {vendor}")
    if len(records) != 13:
        raise AssertionError(f"matrix fixture surfaces: {len(records)}")
    if any("interface[9]" in source for source, _, _, _ in records):
        raise AssertionError("matrix fixture interface[9] must stay vendor-only")
    return records, vendor


MATRIX_MANIFEST_RECORDS, MATRIX_VENDOR_INTERFACES = derive_matrix_manifest_records()
VERSION_SURFACES = Counter(
    (walk, functions) for _, walk, _, functions in MATRIX_MANIFEST_RECORDS
)


def derive_matrix_manifest_tables():
    """The thirteen manifest table rows in producer order: legacy first,
    then interfaces in fixture order skipping the vendor-only [9].
    Manifest rows carry no file offset or export agreement (None) and
    the manifest linkage; versions come from the transcribed tables,
    entries from the derived surface records."""
    interface_versions = []
    for index, (name, table) in enumerate(MATRIX_FIXTURE_INTERFACES):
        if index == 9:
            continue
        if table is None:
            interface_versions.append((0, 0))
        else:
            major, minor, _, _ = MATRIX_FIXTURE_TABLES[table]
            interface_versions.append((major, minor))
    if len(interface_versions) != 12 or len(MATRIX_MANIFEST_RECORDS) != 13:
        raise AssertionError("matrix fixture interface rows drifted")
    # No thirteen-tables assert: passing the guard above means twelve
    # versions zipped with twelve records, so the legacy row plus the zip
    # always number thirteen; anything else fails above first.
    tables = [
        {
            "source": "manifest",
            "version": [2, 40],
            "entries": 68,
            "file_offset": None,
            "linkage": "manifest",
            "exports_agreeing": None,
        }
    ]
    for (major, minor), record in zip(
        interface_versions, MATRIX_MANIFEST_RECORDS[1:]
    ):
        tables.append(
            {
                "source": "manifest",
                "version": [major, minor],
                "entries": record[3],
                "file_offset": None,
                "linkage": "manifest",
                "exports_agreeing": None,
            }
        )
    return tables


MATRIX_MANIFEST_TABLES = derive_matrix_manifest_tables()


def matrix_fixture_path():
    """The version-matrix fixture beside this checkout (self-test only)."""
    return Path(__file__).resolve().parents[1] / MATRIX_FIXTURE_PATH


# Pinned version-matrix fixture bytes (canary build contract).
# Re-pin procedure: after REVIEWING a fixture change, regenerate this
# literal from the reviewed file; record semantic changes as
# MATRIX_FIXTURE_PATCHES entries with reasons instead of silently
# re-pinning. Any unlisted byte difference fails loudly.
MATRIX_FIXTURE_PINNED = rb"""/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* Function-table ABI fixture. Names come from the shared Rust field arrays;
 * this file supplies only the published slot counts and pointer mechanics. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Page-edge interface name placement (interface 12): 1 maps the provider
 * file itself so the name sits in a provider mapping; 0 keeps the
 * historical anonymous page. Only the discovery version-matrix case sets
 * this; every other build is unchanged. */
#ifndef BOUNDARY_PROVIDER_MAP
#define BOUNDARY_PROVIDER_MAP 0
#endif
#if BOUNDARY_PROVIDER_MAP
/* _GNU_SOURCE arrives from the compiler command line (dladdr needs it
 * before any system header); the flagged version-matrix build passes it. */
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#endif

typedef unsigned char CK_BYTE;
typedef unsigned long CK_ULONG;
typedef unsigned long CK_RV;
typedef unsigned long CK_FLAGS;
typedef struct { CK_BYTE major; CK_BYTE minor; } CK_VERSION;
typedef struct { char *pInterfaceName; void *pFunctionList; CK_FLAGS flags; } CK_INTERFACE;
typedef struct { CK_VERSION version; void *functions[104]; } Table;

#define CKR_OK 0UL
#define CKR_ARGUMENTS_BAD 7UL
#define CKR_BUFFER_TOO_SMALL 0x150UL
#ifndef LEGACY_MAJOR
#define LEGACY_MAJOR 2
#endif
#ifndef LEGACY_MINOR
#define LEGACY_MINOR 40
#endif
#ifndef MATRIX_INTERFACES
#define MATRIX_INTERFACES 1
#endif
#ifndef SINGLE_INTERFACE
#define SINGLE_INTERFACE 0
#endif
#ifndef SHORT_LEGACY
#define SHORT_LEGACY 0
#endif
#ifndef MAPPED_LEGACY_WORDS
#define MAPPED_LEGACY_WORDS -1
#endif
#ifndef SPARSE_LEGACY
#define SPARSE_LEGACY -2
#endif
#ifndef LEGACY_PADDING
#define LEGACY_PADDING 0
#endif
#ifndef MAPPED_V32_WORDS
#define MAPPED_V32_WORDS -1
#endif
#ifndef INTERFACE_MAJOR
#define INTERFACE_MAJOR 3
#endif
#ifndef INTERFACE_MINOR
#define INTERFACE_MINOR 2
#endif
#ifndef PRIVACY_FIXTURE
#define PRIVACY_FIXTURE 0
#endif
#ifndef PRIVACY_BLOCKS
#define PRIVACY_BLOCKS 0
#endif
#ifndef UNTRUSTED_TARGETS
#define UNTRUSTED_TARGETS 0
#endif
/* Capacity-only canonical2.40 surface: one getter plus distinct stubs,
 * with remaining slots aliasing the getter. Unused tables/entry points
 * are not populated or exported, so the declared physical tail is exact.
 * The ordinary ABI matrix is unchanged when this opt-in is absent. */
#ifndef CAPACITY_UNIQUE
#define CAPACITY_UNIQUE 0
#endif
#if CAPACITY_UNIQUE < 0 || CAPACITY_UNIQUE > 68
#error "CAPACITY_UNIQUE must be0..68"
#endif

#if PRIVACY_FIXTURE
/* Closed H7 canary sessions only. All other function-table fixtures keep
 * their original no-write CKR_OK behavior. */
static CK_RV object_canary_rv(const char *index, CK_ULONG session) {
    if (strcmp(index, "24") == 0 && session >= 0x701 && session <= 0x705) {
        static const CK_RV results[] = {17, 18, 0x150, 5, 1};
        return results[session - 0x701];
    }
    return CKR_OK;
}
#define TEN_ARGS CK_ULONG a0, CK_ULONG a1, CK_ULONG a2, CK_ULONG a3, CK_ULONG a4, CK_ULONG a5, CK_ULONG a6, CK_ULONG a7, CK_ULONG a8, CK_ULONG a9
#define S(n) static CK_RV s##n(TEN_ARGS) { \
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; \
    (void)a6; (void)a7; (void)a8; (void)a9; \
    if (PRIVACY_BLOCKS) sleep(60); \
    return object_canary_rv(#n, a0); \
}
#else
#define S(n) static CK_RV s##n(void) { return CKR_OK; }
#endif
#define S10(m) S(m##0) S(m##1) S(m##2) S(m##3) S(m##4) S(m##5) S(m##6) S(m##7) S(m##8) S(m##9)
S10(0) S10(1) S10(2) S10(3) S10(4) S10(5) S10(6) S10(7) S10(8) S10(9)
S(100) S(101) S(102) S(103)
#define L10(m) s##m##0, s##m##1, s##m##2, s##m##3, s##m##4, s##m##5, s##m##6, s##m##7, s##m##8, s##m##9
static void *stubs[104] = {
    L10(0), L10(1), L10(2), L10(3), L10(4),
    L10(5), L10(6), L10(7), L10(8), L10(9),
    s100, s101, s102, s103
};

CK_RV C_GetFunctionList(void **out);
#if !CAPACITY_UNIQUE
CK_RV C_GetInterfaceList(CK_INTERFACE *out, CK_ULONG *count);
CK_RV C_GetInterface(void *name, void *version, void **out, CK_FLAGS flags);
#endif

#if CAPACITY_UNIQUE
#define legacy p11scope_capacity_table
Table legacy;
#else
static Table legacy;
#endif
#if !CAPACITY_UNIQUE
static Table t240;
static Table t30;
static Table t31;
static Table t32;
static Table tfuture;
static Table tunknown;
static Table tbad;
#endif
static void *short_legacy;
#if !CAPACITY_UNIQUE
static void *short_v32;
static char *boundary_name;
#endif

static void fill_table(Table *table, CK_BYTE major, CK_BYTE minor, int anchors) {
    table->version = (CK_VERSION){major, minor};
    for (int i = 0; i < 104; i++) table->functions[i] = stubs[i];
    table->functions[3] = (void *)C_GetFunctionList;
#if CAPACITY_UNIQUE
    (void)anchors;
    for (int i = 0; i < 104; i++) table->functions[i] = (void *)C_GetFunctionList;
    for (int i = 0; i < CAPACITY_UNIQUE - 1; i++)
        table->functions[i < 3 ? i : i + 1] = stubs[i];
#else
    if (anchors) {
        table->functions[68] = (void *)C_GetInterfaceList;
        table->functions[69] = (void *)C_GetInterface;
    }
#endif
#if UNTRUSTED_TARGETS
    table->functions[0] = (void *)write; /* preloaded libc, not provider-owned */
    table->functions[1] = (void *)&legacy; /* mapped, but not executable */
#endif
}

static void *mapped_table(Table *table, size_t available) {
    long page = sysconf(_SC_PAGESIZE);
    unsigned char *region = mmap(0, (size_t)page * 2, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) __builtin_trap();
    unsigned char *base = region + page - available;
    memcpy(base, table, available);
    if (munmap(region + page, (size_t)page) != 0) __builtin_trap();
    return base;
}

static void make_short_legacy(void) {
    size_t available = MAPPED_LEGACY_WORDS >= 0
        ? offsetof(Table, functions) + MAPPED_LEGACY_WORDS * sizeof(void *)
        : offsetof(Table, functions) + 68 * sizeof(void *) - 1;
    short_legacy = mapped_table(&legacy, available);
}

#if !CAPACITY_UNIQUE
#if BOUNDARY_PROVIDER_MAP
/* Discovery refuses names outside the provider's own mappings, so the
 * page-edge name lives in a private mapping of the provider file itself
 * (located through dladdr), keeping the exact edge layout with an
 * unmapped guard page. Returns 1 with boundary_name placed, 0 when the
 * file cannot be remapped (deleted, unreachable). */
static int try_provider_boundary_name(void) {
    long page = sysconf(_SC_PAGESIZE);
    Dl_info info;
    struct stat st;
    int fd;
    if (!dladdr((void *)try_provider_boundary_name, &info) || !info.dli_fname)
        return 0;
    fd = open(info.dli_fname, O_RDONLY);
    if (fd < 0) return 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return 0;
    }
    size_t file_pages = ((size_t)st.st_size + (size_t)page - 1) / (size_t)page;
    size_t map_len = (file_pages + 1) * (size_t)page;
    unsigned char *file_region =
        mmap(0, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    close(fd);
    if (file_region == MAP_FAILED) return 0;
    unsigned char *guard = file_region + file_pages * (size_t)page;
    if (munmap(guard, (size_t)page) != 0) {
        munmap(file_region, map_len);
        return 0;
    }
    boundary_name = (char *)(guard - sizeof("PKCS 11"));
    memcpy(boundary_name, "PKCS 11", sizeof("PKCS 11"));
    return 1;
}
#endif
static void make_boundary_name(void) {
    long page = sysconf(_SC_PAGESIZE);
#if BOUNDARY_PROVIDER_MAP
    /* A fallback keeps the fixture alive where the provider file is gone;
     * the name is then refused like any other foreign mapping. */
    if (try_provider_boundary_name()) return;
#endif
    unsigned char *region = mmap(0, (size_t)page * 2, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) __builtin_trap();
    boundary_name = (char *)(region + page - sizeof("PKCS 11"));
    memcpy(boundary_name, "PKCS 11", sizeof("PKCS 11"));
    if (munmap(region + page, (size_t)page) != 0) __builtin_trap();
}
#endif

static void fill(void) {
    static int done;
    if (done) return;
    done = 1;
    fill_table(&legacy, LEGACY_MAJOR, LEGACY_MINOR, 0);
    if (LEGACY_PADDING)
        memset((unsigned char *)&legacy + sizeof(CK_VERSION), 0xa5,
               offsetof(Table, functions) - sizeof(CK_VERSION));
    if (SPARSE_LEGACY >= -1) {
        memset(legacy.functions, 0, sizeof(legacy.functions));
        if (SPARSE_LEGACY >= 0) legacy.functions[SPARSE_LEGACY] = stubs[SPARSE_LEGACY];
    }
#if !CAPACITY_UNIQUE
    fill_table(&t240, 2, 40, 0);
    fill_table(&t30, 3, 0, 1);
    fill_table(&t31, 3, 1, 1);
    fill_table(&t32, INTERFACE_MAJOR, INTERFACE_MINOR, 1);
    if (MAPPED_V32_WORDS >= 0)
        short_v32 = mapped_table(&t32, offsetof(Table, functions) + MAPPED_V32_WORDS * sizeof(void *));
    fill_table(&tfuture, 3, 9, 1);
    fill_table(&tunknown, 4, 0, 1);
    fill_table(&tbad, 3, 2, 0);
    make_boundary_name();
#endif
    if (SHORT_LEGACY || MAPPED_LEGACY_WORDS >= 0) make_short_legacy();
}

CK_RV C_GetFunctionList(void **out) {
    fill();
    if (!out) return CKR_ARGUMENTS_BAD;
    *out = (SHORT_LEGACY || MAPPED_LEGACY_WORDS >= 0) ? short_legacy : (void *)&legacy;
    return CKR_OK;
}

#if CAPACITY_UNIQUE
/* A reload must not perform an unledgered acquisition through an old probe.
 * The controlled target can read this same published table as data, while
 * deliberate C_GetFunctionList activity stays separately gated/ledgered. */
__attribute__((constructor)) static void capacity_initialize(void) { fill(); }
#endif

#if !CAPACITY_UNIQUE
static char exact[] = "PKCS 11";
static char alternate[] = "Acme Standard ABI";
static char deceptive[] = "Vendor Pretend";

CK_RV C_GetInterfaceList(CK_INTERFACE *out, CK_ULONG *count) {
    fill();
    if (!count) return CKR_ARGUMENTS_BAD;
    CK_ULONG needed = MATRIX_INTERFACES ? (SINGLE_INTERFACE ? 1 : 13) : 0;
    if (!out) { *count = needed; return CKR_OK; }
    if (*count < needed) { *count = needed; return CKR_BUFFER_TOO_SMALL; }
    if (MATRIX_INTERFACES) {
        if (SINGLE_INTERFACE) {
            out[0] = (CK_INTERFACE){exact, MAPPED_V32_WORDS >= 0 ? short_v32 : (void *)&t32, 0};
        } else {
            out[0] = (CK_INTERFACE){exact, &t240, 0};
            out[1] = (CK_INTERFACE){exact, &t30, 0};
            out[2] = (CK_INTERFACE){exact, &t31, 0};
            out[3] = (CK_INTERFACE){exact, MAPPED_V32_WORDS >= 0 ? short_v32 : (void *)&t32, 0};
            out[4] = (CK_INTERFACE){exact, &tfuture, 0};
            out[5] = (CK_INTERFACE){exact, &tunknown, 0};
            out[6] = (CK_INTERFACE){alternate, &t32, 0};
            out[7] = (CK_INTERFACE){0, &t30, 0};
            out[8] = (CK_INTERFACE){(char *)(uintptr_t)1, &t31, 0};
            out[9] = (CK_INTERFACE){deceptive, &tbad, 0};
            out[10] = (CK_INTERFACE){alternate, &legacy, 0};
            out[11] = (CK_INTERFACE){exact, 0, 0};
            out[12] = (CK_INTERFACE){boundary_name, &t32, 0};
        }
    }
    *count = needed;
    return CKR_OK;
}

CK_RV C_GetInterface(void *name, void *version, void **out, CK_FLAGS flags) {
    (void)name;
    fill();
    if (!out) return CKR_ARGUMENTS_BAD;
    Table *table = &t32;
    if (version) {
        CK_VERSION requested = *(CK_VERSION *)version;
        if (requested.major == 3 && requested.minor == 0) table = &t30;
        if (requested.major == 3 && requested.minor == 1) table = &t31;
        if (requested.major == 3 && requested.minor == 2) table = &t32;
    }
    static CK_INTERFACE selected;
    selected = (CK_INTERFACE){exact, table, flags};
    *out = &selected;
    return CKR_OK;
}
#endif
"""

# Consumed copy of the reviewed patch table: intended (old, new, reason)
# deltas from the pinned bytes to the live fixture. Empty today: the pin
# is exactly the live file. The test-owned owner of record lives in
# MatrixBuildFlagsTests.TEST_MATRIX_FIXTURE_PATCHES, pinned exactly equal
# there; record future changes there first, under review, then mirror them
# here. Each entry applies exactly once, in order; a missing or ambiguous
# old text fails loudly instead of silently skipping.
MATRIX_FIXTURE_PATCHES = ()


def apply_fixture_patches(pinned, patches):
    """Apply reviewed (old, new, reason) deltas; each old text matches once."""
    text = pinned
    for old, new, reason in patches:
        if text.count(old) != 1:
            raise AssertionError(
                "fixture patch does not apply exactly once: " + reason
            )
        text = text.replace(old, new, 1)
    return text


def first_byte_difference(left, right):
    """Offset of the first differing byte, or the common-prefix length."""
    for index, (left_byte, right_byte) in enumerate(zip(left, right)):
        if left_byte != right_byte:
            return index
    return min(len(left), len(right))


def matrix_fixture_bytes_match_live():
    """The live fixture is byte-exact with pinned + reviewed patches.

    Only line-ending normalisation applies; every other byte difference
    fails. On mismatch the message shows the first differing offset with
    byte context on both sides (lossless repr, no decoding).
    """
    live = matrix_fixture_path().read_bytes().replace(b"\r\n", b"\n")
    expected = apply_fixture_patches(
        MATRIX_FIXTURE_PINNED.replace(b"\r\n", b"\n"), MATRIX_FIXTURE_PATCHES
    )
    if live == expected:
        return
    at = first_byte_difference(live, expected)
    require(
        False,
        "matrix fixture bytes drifted at offset {} (live {} bytes, expected "
        "{} bytes):\nlive:     {!r}\nexpected: {!r}".format(
            at, len(live), len(expected),
            live[max(0, at - 48):at + 48], expected[max(0, at - 48):at + 48],
        ),
    )


def fixture_bytes_comparison_has_no_normaliser(source_text):
    """Static self-check: the byte comparison normalises line endings and
    nothing else. `source_text` is this file's own comparison-function
    sources (or a synthetic snippet under test). The patch-table rewrite
    is explicit reviewed text, not a normaliser: only its exact-once
    `replace(old, new, 1)` form is allowed besides line endings."""
    if "def matrix_fixture_bytes_match_live(" in source_text:
        bodies = []
        for name in (
            "def apply_fixture_patches(",
            "def first_byte_difference(",
            "def matrix_fixture_bytes_match_live(",
        ):
            part = source_text.split(name, 1)
            if len(part) != 2:
                raise AssertionError(
                    "fixture comparison is missing " + name.rstrip("(")
                )
            bodies.append(part[1].split("\ndef ", 1)[0])
        body = "\n".join(bodies)
    else:
        body = source_text
    for banned in ("re.", ".strip(", ".lower(", ".upper(", ".split(",
                  ".casefold(", "collapse", "normalize", "unicodedata",
                  ".encode(", ".decode(", "difflib"):
        if banned in body:
            raise AssertionError(
                "fixture comparison uses a forbidden normaliser: " + banned
            )
    if body.count('replace(b"\\r\\n", b"\\n")') != 2:
        raise AssertionError(
            "fixture comparison must normalise line endings on both sides"
        )
    allowed_replaces = {'b"\\r\\n", b"\\n"', "old, new, 1"}
    for found in re.findall(r"\.replace\(([^)]*)\)", body):
        if found not in allowed_replaces:
            raise AssertionError(
                "fixture comparison replaces beyond line endings and patches: "
                + found
            )




def matrix_fixture_transcription_matches_source():
    """The transcription above is exactly the canary build of the fixture.

    Parses crates/discover/tests/fixture/version_matrix.c strictly: build
    defaults, name bytes, fill versions/anchors/assignments, and the
    thirteen out[] rows of the multi-interface branch. Any drift fails
    loudly here so the derived expectation is consciously re-pinned,
    never silently stale. The build invocations' -D flags are pinned by
    the MatrixBuildFlagsTests case in the canary-evidence suite (a staged
    checker must not reference the build script: the staging closure
    would walk it transitively and demand it as a runner).
    """
    text = matrix_fixture_path().read_text(encoding="utf-8")
    lines = text.splitlines()

    def defines(name):
        matches = re.findall(rf"^#define {name} (-?\d+)$", text, re.M)
        require(len(matches) == 1, f"matrix fixture {name} default is not unique")
        return int(matches[0])

    config = {
        name: defines(name)
        for name in (
            "LEGACY_MAJOR",
            "LEGACY_MINOR",
            "MATRIX_INTERFACES",
            "SINGLE_INTERFACE",
            "SHORT_LEGACY",
            "MAPPED_LEGACY_WORDS",
            "SPARSE_LEGACY",
            "LEGACY_PADDING",
            "MAPPED_V32_WORDS",
            "INTERFACE_MAJOR",
            "INTERFACE_MINOR",
            "CAPACITY_UNIQUE",
            "BOUNDARY_PROVIDER_MAP",
            "UNTRUSTED_TARGETS",
        )
    }
    require(
        config
        == {
            "LEGACY_MAJOR": 2,
            "LEGACY_MINOR": 40,
            "MATRIX_INTERFACES": 1,
            "SINGLE_INTERFACE": 0,
            "SHORT_LEGACY": 0,
            "MAPPED_LEGACY_WORDS": -1,
            "SPARSE_LEGACY": -2,
            "LEGACY_PADDING": 0,
            "MAPPED_V32_WORDS": -1,
            "INTERFACE_MAJOR": 3,
            "INTERFACE_MINOR": 2,
            "CAPACITY_UNIQUE": 0,
            "BOUNDARY_PROVIDER_MAP": 0,
            "UNTRUSTED_TARGETS": 0,
        },
        f"matrix fixture canary build defaults drifted: {config!r}",
    )
    # The corroboration rule needs the three exports present.
    for export in ("C_GetFunctionList", "C_GetInterfaceList", "C_GetInterface"):
        require(
            len(re.findall(rf"^CK_RV {export}\(.*\);$", text, re.M)) == 1,
            f"matrix fixture export declaration drifted: {export}",
        )
    # The producer classifies exact_standard only when the read bytes
    # equal these literals; pin the semantic bytes, not the identifiers.
    for ctype, literal in (
        ("exact", "PKCS 11"),
        ("alternate", "Acme Standard ABI"),
        ("deceptive", "Vendor Pretend"),
    ):
        require(
            len(re.findall(rf'^static char {ctype}\[\] = "{literal}";$', text, re.M))
            == 1,
            f"matrix fixture {ctype} name bytes drifted",
        )
    stripped = [line.strip() for line in lines]

    def pinned_line(wanted, what, scope=None):
        pool = stripped if scope is None else scope
        found = [index for index, line in enumerate(pool) if line == wanted]
        require(len(found) == 1, f"matrix fixture {what} drifted")
        return found[0]

    # Every table goes through the one fill_table: versions come from its
    # parameters, words from the unconditional stubs loop, the [3] anchor
    # unconditionally, and the [68]/[69] anchors under exactly `anchors`.
    # Scoped to the function body: the preprocessor gates repeat elsewhere.
    fill_head = pinned_line(
        "static void fill_table(Table *table, CK_BYTE major, CK_BYTE minor, int anchors) {",
        "fill_table signature",
    )
    depth = 0
    fill_ends = []
    for index in range(fill_head, len(stripped)):
        depth += stripped[index].count("{") - stripped[index].count("}")
        if index > fill_head and depth == 0:
            fill_ends.append(index)
            break
    require(len(fill_ends) == 1, "matrix fixture fill_table body drifted")
    fill_body = stripped[fill_head:fill_ends[0]]
    pinned_line(
        "table->version = (CK_VERSION){major, minor};",
        "version assignment",
        fill_body,
    )
    pinned_line(
        "for (int i = 0; i < 104; i++) table->functions[i] = stubs[i];",
        "stubs fill",
        fill_body,
    )
    pinned_line(
        "table->functions[3] = (void *)C_GetFunctionList;",
        "C_GetFunctionList anchor",
        fill_body,
    )
    capacity_at = pinned_line("#if CAPACITY_UNIQUE", "capacity gate", fill_body)
    else_at = pinned_line("#else", "capacity branch", fill_body)
    anchors_at = pinned_line("if (anchors) {", "anchor gate", fill_body)
    anchor68_at = pinned_line(
        "table->functions[68] = (void *)C_GetInterfaceList;",
        "C_GetInterfaceList anchor",
        fill_body,
    )
    anchor69_at = pinned_line(
        "table->functions[69] = (void *)C_GetInterface;",
        "C_GetInterface anchor",
        fill_body,
    )
    require(
        capacity_at < else_at < anchors_at < anchor68_at < anchor69_at,
        "matrix fixture anchor block reordered",
    )
    pinned_line(
        "table->functions[0] = (void *)write; /* preloaded libc, not provider-owned */",
        "untrusted-targets block",
        fill_body,
    )
    pinned_line(
        "table->functions[1] = (void *)&legacy; /* mapped, but not executable */",
        "untrusted-targets block",
        fill_body,
    )
    require(
        sum("table->functions[" in line for line in stripped) == 8,
        "matrix fixture function-word assignments drifted",
    )
    # The legacy-only mutations stay dead under the pinned defaults only
    # while their guards keep this shape.
    pinned_line("if (LEGACY_PADDING)", "legacy padding guard")
    pinned_line("if (SPARSE_LEGACY >= -1) {", "sparse legacy guard")
    pinned_line(
        "CK_ULONG needed = MATRIX_INTERFACES ? (SINGLE_INTERFACE ? 1 : 13) : 0;",
        "interface count literal",
    )

    def value(token):
        token = token.strip()
        if re.fullmatch(r"[A-Z_]+", token):
            return config[token]
        return int(token)

    tables = {}
    for match in re.finditer(
        r"fill_table\(&(\w+),\s*([^,]+),\s*([^,]+),\s*(\d+)\);", text
    ):
        key, major, minor, anchors = match.groups()
        require(key not in tables, f"matrix fixture table filled twice: {key}")
        require(
            anchors in ("0", "1"),
            f"matrix fixture {key} anchor token is not 0/1: {anchors}",
        )
        tables[key] = (value(major), value(minor), anchors == "1")
    require(
        tables
        == {
            key: (major, minor, anchors)
            for key, (major, minor, anchors, _) in MATRIX_FIXTURE_TABLES.items()
        },
        f"matrix fixture tables drifted: {tables!r}",
    )
    # Only the multi-interface branch publishes the thirteen rows; drop
    # the single-interface branch textually (it reuses out[0]).
    single = [index for index, line in enumerate(lines) if "if (SINGLE_INTERFACE)" in line]
    require(len(single) == 1, "matrix fixture single-interface branch drifted")
    rest = lines[single[0]:]
    ends = [
        offset
        for offset, line in enumerate(rest)
        if line.strip() == "} else {"
    ]
    require(len(ends) == 1, "matrix fixture branch split drifted")
    branch = "\n".join(rest[ends[0] + 1:])
    rows = {}
    for match in re.finditer(
        r"out\[(\d+)\] = \(CK_INTERFACE\)\{([^,]+),\s*(.+),\s*0\};", branch
    ):
        index, name, table = match.groups()
        index = int(index)
        require(index not in rows, f"matrix fixture row published twice: {index}")
        name = name.strip()
        table = table.strip()
        ternary = "MAPPED_V32_WORDS >= 0 ? short_v32 : (void *)&t32"
        if table == ternary:
            table = "&t32"
        rows[index] = (name, table)
    names = {
        "exact": "exact",
        "alternate": "alternate",
        "deceptive": "deceptive",
        "0": "null",
        "(char *)(uintptr_t)1": "bad_ptr",
        "boundary_name": "boundary_name",
    }
    parsed_rows = []
    for _, (name, table) in sorted(rows.items()):
        require(name in names, f"matrix fixture interface name drifted: {name}")
        require(
            table == "0" or table.startswith("&"),
            f"matrix fixture interface table drifted: {table}",
        )
        parsed_rows.append(
            (names[name], None if table == "0" else table.removeprefix("&"))
        )
    require(
        sorted(rows) == list(range(13)),
        f"matrix fixture interface rows drifted: {sorted(rows)!r}",
    )
    require(
        tuple(parsed_rows) == MATRIX_FIXTURE_INTERFACES,
        f"matrix fixture interfaces drifted: {parsed_rows!r}",
    )
    # Byte-exact backstop over the fine-grained pins above: the whole
    # live file must equal pinned bytes plus reviewed patches. Anything
    # the pins cannot see (moves, reorders, re-nests, comments,
    # whitespace, string bytes) fails here with the first offset.
    matrix_fixture_bytes_match_live()
# SCANNED — the canary workload maps the provider *before* attach, so both
# sources describe it. LP64 scans three complete tables and reports one
# conflict; ILP32 also scans the 3.1, 3.2 and future-minor 3.9 tables and agrees
# with the manifest. These exact subsets describe the selected compiled
# fixtures' file-backed page tails, not a version restriction in the scanner.
# Tables built at run time in .bss are not object-level scan failures. Every
# scanned table remains an exact per-source record.
#
# What the union does *not* change is the attach plan: 104 slots and 208 probes,
# exactly as before, because a slot is one {object, file offset} however many
# sources named it. `surfaces` keeps the per-source records, so the scan adds
# three baseline LP64 surfaces (13 -> 16) or six ILP32 surfaces (13 -> 19).
# A terminal LP64 3.1 table can additionally contribute a complete or
# page-bounded partial observation; validate its own extent below.
# Independent exported callbacks can retain a larger same-base prefix beside
# the common68 view. ILP32 can also expose tbad's68 and tunknown's68/92 views;
# these are bounded recovery observations, not additional manifest demand.
# `table_entries` counts exact target occurrences across sources, so neither
# scan subset changes the 1056-entry union.
#
# Typed scan-table baselines: (major, minor, walk, functions). These are
# runtime observations of the compiled fixtures' file-backed page tails, not
# fixture definitions, so they stay transcribed; the partition matches each
# by exact full-source equality ("<discovery path> table M.m"). The
# terminal-3.1 extra stays adaptive in version_canary_scan_shape below.
MATRIX_SCAN_BASELINE_LP64 = (
    (2, 40, "full", 68),
    (2, 40, "full", 68),
    (3, 0, "full", 92),
)
MATRIX_SCAN_BASELINE_IA32 = MATRIX_SCAN_BASELINE_LP64 + (
    (3, 1, "full", 92),
    (3, 2, "full", 104),
    (3, 9, "known_prefix", 104),
)
VERSION_SURFACES_SCANNED = VERSION_SURFACES + Counter(
    (walk, functions) for _, _, walk, functions in MATRIX_SCAN_BASELINE_LP64
)
VERSION_SURFACES_SCANNED_IA32 = VERSION_SURFACES_SCANNED + Counter(
    (walk, functions)
    for _, _, walk, functions in MATRIX_SCAN_BASELINE_IA32[len(MATRIX_SCAN_BASELINE_LP64):]
)
def matrix_shape(surfaces):
    """The fixed matrix observation counts around a surface Counter:
    single source for the shape tuples and exact_matrix_observation."""
    return (1056, 104, 208, surfaces, MATRIX_VENDOR_INTERFACES, "ok")


VERSION_SHAPE_MANIFEST_ONLY = matrix_shape(VERSION_SURFACES)
VERSION_SHAPE_SCANNED = matrix_shape(VERSION_SURFACES_SCANNED)
VERSION_SHAPE_SCANNED_IA32 = matrix_shape(VERSION_SURFACES_SCANNED_IA32)
VERSION_TABLES_MANIFEST_ONLY = Counter(
    {
        ("manifest", (0, 0), 0): 1,
        ("manifest", (2, 40), 68): 3,
        ("manifest", (3, 0), 92): 2,
        ("manifest", (3, 1), 92): 2,
        ("manifest", (3, 2), 104): 3,
        ("manifest", (3, 9), 104): 1,
        ("manifest", (4, 0), 68): 1,
    }
)
VERSION_TABLES_SCANNED = VERSION_TABLES_MANIFEST_ONLY + Counter(
    {("scan", (2, 40), 68): 2, ("scan", (3, 0), 92): 1}
)
VERSION_TABLES_SCANNED_IA32 = VERSION_TABLES_SCANNED + Counter(
    {("scan", (3, 1), 92): 1, ("scan", (3, 2), 104): 1, ("scan", (3, 9), 104): 1}
)
DISCOVERY_SUBJECT = "discovery subject"
DISCOVERY_UNAVAILABLE = "discovery unavailable"
ENTRY_UNAVAILABLE = "function entry unavailable"
TABLE_UNAVAILABLE = "function table unavailable in file-backed data"
SHARED_OVERLAY_UNCERTAINTY = (
    "shared-overlay physical identity is uncertain; a distinct byte-identical "
    "instance may be unobserved"
)
# Audit F-13: render.rs `capture_skipped_out` emits this sixth reason when
# equal mapping keys carry unequal or unavailable full opened-file
# identities. It is a discovery-scope loss (subject `discovery subject`),
# not an entry loss; the validator must accept what the producer emits.
PHYSICAL_IDENTITY_AMBIGUITY = (
    "physical identity is ambiguous; the collision group was not attached"
)
# Retired (owner-approved 2026-09-27): render.rs `capture_skipped_out`
# keeps this seventh reason so old captures still validate, but the
# scanner no longer emits it — the known-prefix scan walks every 2.x/3.x
# word it sees instead of refusing future minors at the `spans_for` gate.
# Fixed string, never with version numbers attached.
UNSUPPORTED_TABLE_VERSION = (
    "unsupported function-table version; the scanner does not walk this layout"
)
# OD34: fixed product-limit skips name their limit instead of redacting to
# `discovery unavailable` (render.rs `capture_skipped_out` allowlist). Each
# is fixed product wording with no target-derived data; the view form
# normalizes the configured limit value out so the public vocabulary stays
# finite. The validator must accept what the producer emits.
PROCESS_VIEW_CAPACITY_EXHAUSTED = (
    "capture process-view capacity was exhausted; remaining generations were not scanned"
)
LOADER_CONTEXT_CAPACITY_EXHAUSTED = "loader context capacity 256 is exhausted"
LOADER_CONTEXT_CHILD_RESERVE = (
    "loader contexts 249-256 are reserved for the run's own command; "
    "a descendant arm past 248 was refused"
)
LOADER_SCAN_LEDGER_EXCEEDED = (
    "a deferred loader memory scan exceeded the bounded loader-context ledger"
)
LOADER_ARM_LEDGER_FULL = "the bounded loader-arm catch-up ledger was full"
# Renewing work ceiling (ruling 11:38): an interval that exhausts the
# discovery work budget files this one fixed row and retries next
# interval (render.rs `capture_skipped_out` work-ceiling arm). Fixed
# product wording with no target-derived data; repeat filings dedupe
# to the same row. The validator must accept what the producer emits.
DISCOVERY_WORK_CEILING_DEFERRED = (
    "capture discovery work ceiling reached; "
    "the interval's remaining work was deferred to the next interval"
)
# Tick-quantum and admission-window deferrals: a tick that exhausted
# its deep-scan budget, or newcomers pending beyond its admission
# budget, defers the remainder to the next tick (render.rs
# `capture_skipped_out` tick arms). Fixed product wording with no
# target-derived data; the isolation shape's counts normalize out
# here and ride in `evidence.scheduling.newcomer_queue`, never in
# the reason. The validator must accept what the producer emits.
TICK_QUANTUM_DEFERRED = (
    "tick deep-scan quantum exhausted; "
    "the tick's remaining views were deferred to the next tick"
)
ADMISSION_WINDOW_PENDING = (
    "tick admission window exhausted; "
    "pending new processes were deferred to the next tick"
)
# View-collapse fix1: the deep-scan selection cap names its limit with one
# finite sentence (render.rs `capture_skipped_out` scan-cap arm). The three
# engine forms (initial, live, deferred) carry only digit counts plus fixed
# wording; the counts normalize out here and ride in
# `evidence.deep_scan_selection`, never in the reason.
DEEP_SCAN_SELECTION_CAPPED = (
    "discovery deep-scan selection was capped; "
    "unselected processes may contain undiscovered providers"
)
# Never-stop (2026-11-05): per-object manifest/pre-arm skips and live
# discovery transport failures project to these finite reasons.
MANIFEST_OBJECT_UNAVAILABLE = "manifest object unavailable"
PREARM_OBJECT_UNAVAILABLE = "prearm object unavailable"
DISCOVERY_TRANSPORT_UNAVAILABLE = "discovery transport unavailable"
# Gap-noise folds: mid-flight exits, scan-budget stops and
# loader-context misses project to these finite reasons instead of
# the generic redaction (render.rs `capture_skipped_out` fold arms).
# Each folds exact internal pairs only; folding renames rows, never
# drops them. The validator must accept what the producer emits.
MID_FLIGHT_REASON = "process exited mid-flight"
# A process whose memory re-scan failed while it exited, proven exited:
# one finite row (render.rs `EXIT_RESCAN_PUBLIC_REASON`), its counts and
# bounded per-process list in the `exit_rescan_*` evidence keys.
EXIT_RESCAN_REASON = "process exited during its memory re-scan"
EXIT_RESCAN_KEYS = frozenset({
    "exit_rescan_processes", "exit_rescan_calls",
    "exit_rescan_list", "exit_rescan_list_dropped",
})
EXIT_RESCAN_ENTRY_KEYS = frozenset({
    "pid", "start_time", "executable", "calls", "unscanned_mapping",
})
EXIT_RESCAN_LIST_LIMIT = 16
EXIT_RESCAN_EXECUTABLE_UNKNOWN = {"not_retained", "unreadable"}
# A held process never proven exited by capture end keeps the memory
# latch under its own named row (render.rs
# `EXIT_RESCAN_UNPROVEN_PUBLIC_REASON`).
EXIT_RESCAN_UNPROVEN_REASON = "exit not proven at capture end"
SCAN_BUDGET_REASON = "scan budget exhausted"
LOADER_CONTEXT_REASON = "no unique attached loader context"
# A program whose mappings changed during each of up to 30 looks at it.
MAPPINGS_KEPT_CHANGING_REASON = (
    "a program changed its mappings each time p11scope read it, so a library "
    "was not looked at in that program; its calls may be missing"
)
# Run-tree (v0.7.0): a run that follows the command's child processes
# files its scope gaps under its own subject with finite reasons
# (render.rs `capture_skipped_out` run-tree arm). The survivor count
# rides in `evidence.run_tree_handed_back`, never in the reason, so
# the vocabulary stays finite.
RUN_TREE_SUBJECT = "run process tree"
RUN_TREE_SURVIVORS = (
    "process-tree members were still present when the command exited; "
    "their calls after the run end are out of scope"
)
RUN_TREE_DEGRADED = "only the started command is observed"
RUN_TREE_MEMBERSHIP_UNKNOWN = "handed-back descendants are unknown"
RUN_TREE_REASONS = {
    RUN_TREE_SURVIVORS,
    RUN_TREE_DEGRADED,
    RUN_TREE_MEMBERSHIP_UNKNOWN,
}
# Counting-coverage retirements: live attached counting slots detached by a
# mid-capture global retire file one fixed gap row under their own subject
# (render.rs `capture_skipped_out` coverage arm). The affected-slot count
# rides in `evidence.coverage_retired_slots`, the interval in the record's
# `coverage_retired` unobserved window, never in the reason.
COVERAGE_RETIRED_SUBJECT = "counting coverage"
COVERAGE_RETIRED_REASON = (
    "counting probes were retired mid-capture; "
    "calls in the retire window were not observed"
)
REWRITTEN_FILE_REASON = (
    "a provider file was rewritten during the capture; "
    "calls after the change were not counted until its new bytes were hooked"
)
REWRITTEN_FILE_PAUSE_REASON = (
    "a provider file was rewritten again and again; its new bytes were read "
    "only after a pause of up to 60 seconds, and calls in the pause were not counted"
)
COVERAGE_RETIRED_REASONS = {
    COVERAGE_RETIRED_REASON,
    REWRITTEN_FILE_REASON,
    REWRITTEN_FILE_PAUSE_REASON,
}
# Owned-pause arm failures: a run whose pause arm failed before the first
# epoch files one fixed gap row under its own subject (render.rs
# `capture_skipped_out` pause arm). The failed arm's count rides in
# `evidence.pause_partial`, never in the reason. A release the failed arm
# could not prove files the second fixed row under the same subject, and an
# authorization withdrawn while a hook could still win it files one that says
# why there is no proof.
PAUSE_SKIP_SUBJECT = "owned pause"
PAUSE_ARM_FAILED_REASON = (
    "the pause arm failed before the first epoch; "
    "the owned child ran without pause protection"
)
PAUSE_RELEASE_UNPROVEN_REASON = (
    "the release after a failed pause arm could not be proven; "
    "the owned child may have waited stopped"
)
PAUSE_STOP_DOUBT_REASONS = {
    "the owned pause was withdrawn without proof that no hook had used it "
    f"({why}); the owned child may have been stopped and was resumed"
    for why in (
        "a stop was seen on the child",
        "the state of the child could not be read",
        "running hooks could not be waited for",
        "the key could not be removed",
        "the key was missing or unreadable",
        "the result of the arm is not known",
    )
}
PAUSE_ARM_FAILED_REASONS = {
    PAUSE_ARM_FAILED_REASON,
    PAUSE_RELEASE_UNPROVEN_REASON,
    *PAUSE_STOP_DOUBT_REASONS,
}
# Run first-map stop gaps: a run whose member-stop object (or watchdog)
# could not start files one fixed gap row under its own subject
# (render.rs `capture_skipped_out` member-stop arm). No call count is
# claimed, never guessed.
MEMBER_STOP_SKIP_SUBJECT = "run first-map stop"
MEMBER_STOP_UNAVAILABLE_REASON = (
    "the run first-map stop was unavailable; "
    "descendants ran without first-map protection"
)
MEMBER_STOP_UNAVAILABLE_REASONS = {MEMBER_STOP_UNAVAILABLE_REASON}
# Learned-file gaps (v0.7.0): a provider the fanotify drain staged files
# one fixed first-run gap under its own subject; overflow, the
# per-capture cap and unavailable learning file their own aggregate
# rows there (render.rs `capture_skipped_out` learned arm). Anything
# else under the subject redacts to the generic discovery pair. Counts
# ride in `evidence.learned_staged_files`, `evidence.learned_event_loss`
# and `evidence.learned_cap_skipped`, never in the reason.
LEARNED_SKIP_SUBJECT = "learned provider file"
LEARNED_FIRST_RUN_REASON = (
    "a provider file was learned after its first use; "
    "its earlier calls were not observed"
)
LEARNED_OVERFLOW_REASON = (
    "file-learning events were lost; "
    "some provider files may not have been learned"
)
LEARNED_CAP_REASON = (
    "file learning reached its 32-file per-capture cap; "
    "further provider files were not learned"
)
LEARNED_TABLE_CAP_REASON = (
    "table learning reached its 32-module per-capture cap; "
    "further provider tables were not learned"
)
LEARNED_TABLE_UNBOUND_REASON = (
    "a learned provider's tables lost their pinned identity; "
    "its calls were not observed"
)
LEARNED_TABLE_LATE_REASON = (
    "the function table of a learned provider file was read late or not at all; "
    "calls through it to functions that are not exported may be missing before that"
)
LEARNED_TABLE_FILE_ONLY_REASON = (
    "no program was seen receiving the function table of a learned provider file; "
    "calls through another table than the ones in the file may be missing"
)
LEARNED_TABLE_SEARCH_ENDED_REASON = (
    "the search for function tables in a learned provider file used up its "
    "allowance before the end of the file; calls through a table it did not reach "
    "may be missing"
)
LEARNED_TABLE_TOO_MANY_REASON = (
    "a learned provider file has more relocations or function tables than p11scope "
    "reads from a file; calls of very short tools through its tables may be missing"
)
LEARNED_UNAVAILABLE_REASON = (
    "file learning was unavailable; short-lived first loads "
    "of new provider files were not learned"
)
LEARNED_REPLACED_DELETED_REASON = (
    "a provider file was replaced or deleted before staging; "
    "it was not learned"
)
LEARNED_DISABLED_REASON = (
    "file learning was disabled by the operator; short-lived first loads "
    "of new provider files were not learned"
)
LEARNED_MOUNT_NAMESPACE_REASON = (
    "file learning cannot see filesystems outside the observer's mount "
    "namespace; provider files opened only there were not learned"
)
LEARNED_UNMARKED_REASON = (
    "some filesystems were not marked for file learning, or a re-mark "
    "pass was still pending or could not start; short-lived first loads "
    "of new provider files opened only there were not learned"
)
LEARNED_UNJOINED_REASON = (
    "a learned loader note never joined a planned row; "
    "its file is listed unattached"
)
LEARNED_NOTE_AMBIGUOUS_REASON = (
    "a learned note key names more than one live file; "
    "the note is listed without file details"
)
LEARNED_NOTE_UNPINNED_REASON = (
    "no live pin remains for a learned note key; "
    "the note is listed without file details"
)
LEARNED_PROOF_PAST_RETENTION_REASON = (
    "a provider file's tables extended past the proof's byte "
    "retention, so its exports could not be established; "
    "it was not learned"
)
LEARNED_PROOF_SCATTERED_REASON = (
    "a provider file's section and dynamic-segment views "
    "disagreed, so its exports could not be established; "
    "it was not learned"
)
LEARNED_PROOF_WITNESS_REASON = (
    "a provider file's exports witness faulted mid-walk, "
    "so its exports could not be established; it was not learned"
)
LEARNED_PROOF_REFUSED_REASON = (
    "a provider file refused examination, so its exports "
    "could not be established; it was not learned"
)
LEARNED_PROOF_BUDGET_REASON = (
    "a provider file exhausted the hash-work budget, "
    "so its exports could not be established; it was not learned"
)
LEARNED_SKIP_REASONS = {
    LEARNED_FIRST_RUN_REASON,
    LEARNED_OVERFLOW_REASON,
    LEARNED_CAP_REASON,
    LEARNED_TABLE_CAP_REASON,
    LEARNED_TABLE_UNBOUND_REASON,
    LEARNED_TABLE_LATE_REASON,
    LEARNED_TABLE_FILE_ONLY_REASON,
    LEARNED_TABLE_SEARCH_ENDED_REASON,
    LEARNED_TABLE_TOO_MANY_REASON,
    LEARNED_UNAVAILABLE_REASON,
    LEARNED_REPLACED_DELETED_REASON,
    LEARNED_DISABLED_REASON,
    LEARNED_MOUNT_NAMESPACE_REASON,
    LEARNED_UNMARKED_REASON,
    LEARNED_UNJOINED_REASON,
    LEARNED_NOTE_AMBIGUOUS_REASON,
    LEARNED_NOTE_UNPINNED_REASON,
    LEARNED_PROOF_PAST_RETENTION_REASON,
    LEARNED_PROOF_SCATTERED_REASON,
    LEARNED_PROOF_WITNESS_REASON,
    LEARNED_PROOF_REFUSED_REASON,
    LEARNED_PROOF_BUDGET_REASON,
}
# Metrics short-lived scope (v0.7.2 disclosure): a metrics-lane
# capture that lost short-lived processes files one fixed row under
# its own subject (render.rs `capture_skipped_out` metrics arm).
# The gap count rides in `evidence.pid_descendant_gaps`, never in
# the reason.
METRICS_SKIP_SUBJECT = "metrics short-lived scope"
METRICS_SHORT_LIVED_REASON = (
    "providers loaded only by short-lived processes are not attached "
    "in metrics mode (no file learning)"
)
METRICS_SKIP_REASONS = {METRICS_SHORT_LIVED_REASON}
# The two minimal-row gaps: a learned note that never joined a pin
# publishes its row without a digest (never an invented one). The
# unjoined-note reason keeps its digest (its pin is known), so it never
# covers a digest-less row.
MINIMAL_ROW_GAP_REASONS = {
    LEARNED_NOTE_AMBIGUOUS_REASON,
    LEARNED_NOTE_UNPINNED_REASON,
}
# Owned-handoff (v0.7.0): a run whose startup step failed after probes
# attached seals a partial report naming the failed step, with every
# drain and read failure behind it as a named gap under its own subject
# (src/run.rs `HANDOFF_REASON_*` / `HANDOFF_GAP_*`). The raw error chains
# stay in diagnostics; the document keeps these fixed pairs only.
HANDOFF_STEP_SUBJECTS = frozenset({
    "pause arm",
    "exec handoff",
    "post-release pause revalidation",
})
HANDOFF_STEP_PROFILE = (
    "the owned startup step failed before the capture loop; "
    "the report holds what was captured up to the failure"
)
HANDOFF_STEP_TRACE = (
    "the owned startup step failed before the capture loop; "
    "the trace holds what was captured up to the failure"
)
HANDOFF_IDENTITY = (
    "the terminal identity recheck failed; provider sameness is unproven"
)
HANDOFF_TAIL_RETIRE = (
    "the reaped child's tail could not be retired; "
    "its events may be missing or double-counted"
)
HANDOFF_TAIL_CANCELLED = (
    "the reaped child's tail drain was cancelled; its events are unproven"
)
HANDOFF_TAIL_DEADLINE = (
    "the reaped child's tail drain reached its deadline; "
    "its events are unproven"
)
HANDOFF_TAIL_DRAIN = (
    "the reaped child's tail drain failed; its events are unproven"
)
HANDOFF_EVENTS_DRAIN = (
    "the terminal event drain failed; calls past the failure are unproven"
)
HANDOFF_EVENTS_OPEN = "the EVENTS reader could not be opened; calls are unproven"
HANDOFF_COUNTER = "the terminal counter read failed; counts are unproven"
HANDOFF_RING_LOSS = "the ring-loss line could not be emitted; loss is unproven"
HANDOFF_KERNEL = "the terminal kernel evidence read failed; loss is unproven"
HANDOFF_GAP_PROVIDER_IDENTITY = "provider identity"
HANDOFF_GAP_ORIGINAL_ROOT_TAIL = "original root tail"
HANDOFF_GAP_EVENTS_DRAIN = "events drain"
HANDOFF_GAP_COUNTER_COLLECTION = "counter collection"
HANDOFF_GAP_RING_LOSS = "ring loss report"
HANDOFF_GAP_KERNEL_EVIDENCE = "kernel evidence"
HANDOFF_GAP_SUBJECTS = frozenset({
    HANDOFF_GAP_PROVIDER_IDENTITY,
    HANDOFF_GAP_ORIGINAL_ROOT_TAIL,
    HANDOFF_GAP_EVENTS_DRAIN,
    HANDOFF_GAP_COUNTER_COLLECTION,
    HANDOFF_GAP_RING_LOSS,
    HANDOFF_GAP_KERNEL_EVIDENCE,
})
HANDOFF_SUBJECTS = HANDOFF_STEP_SUBJECTS | HANDOFF_GAP_SUBJECTS
HANDOFF_REASONS_BY_SUBJECT = {
    HANDOFF_GAP_PROVIDER_IDENTITY: frozenset({HANDOFF_IDENTITY}),
    HANDOFF_GAP_ORIGINAL_ROOT_TAIL: frozenset({
        HANDOFF_TAIL_RETIRE, HANDOFF_TAIL_CANCELLED, HANDOFF_TAIL_DEADLINE,
        HANDOFF_TAIL_DRAIN,
    }),
    HANDOFF_GAP_EVENTS_DRAIN: frozenset(
        {HANDOFF_EVENTS_DRAIN, HANDOFF_EVENTS_OPEN}
    ),
    HANDOFF_GAP_COUNTER_COLLECTION: frozenset({HANDOFF_COUNTER}),
    HANDOFF_GAP_RING_LOSS: frozenset({HANDOFF_RING_LOSS}),
    HANDOFF_GAP_KERNEL_EVIDENCE: frozenset({HANDOFF_KERNEL}),
}
HANDOFF_REASONS_BY_SUBJECT.update({
    subject: frozenset({HANDOFF_STEP_PROFILE, HANDOFF_STEP_TRACE})
    for subject in HANDOFF_STEP_SUBJECTS
})
HANDOFF_REASONS = frozenset(
    reason
    for reasons in HANDOFF_REASONS_BY_SUBJECT.values()
    for reason in reasons
)
DISCOVERY_REASONS = {
    DISCOVERY_UNAVAILABLE,
    TABLE_UNAVAILABLE,
    SHARED_OVERLAY_UNCERTAINTY,
    PHYSICAL_IDENTITY_AMBIGUITY,
    UNSUPPORTED_TABLE_VERSION,
    "static probe coverage gap incomplete",
    "static probes detached and exact pairs reattached",
    PROCESS_VIEW_CAPACITY_EXHAUSTED,
    DEEP_SCAN_SELECTION_CAPPED,
    LOADER_CONTEXT_CAPACITY_EXHAUSTED,
    LOADER_CONTEXT_CHILD_RESERVE,
    LOADER_SCAN_LEDGER_EXCEEDED,
    LOADER_ARM_LEDGER_FULL,
    DISCOVERY_WORK_CEILING_DEFERRED,
    TICK_QUANTUM_DEFERRED,
    ADMISSION_WINDOW_PENDING,
    MANIFEST_OBJECT_UNAVAILABLE,
    PREARM_OBJECT_UNAVAILABLE,
    DISCOVERY_TRANSPORT_UNAVAILABLE,
    MID_FLIGHT_REASON,
    EXIT_RESCAN_REASON,
    EXIT_RESCAN_UNPROVEN_REASON,
    SCAN_BUDGET_REASON,
    MAPPINGS_KEPT_CHANGING_REASON,
    LOADER_CONTEXT_REASON,
}
ENTRY_REASONS = {"null pointer", ENTRY_UNAVAILABLE}
# The one gated entry-like skip whose subject is not a standard function: a
# null slot in an unlinked table, renamed `unknown` by the mislabel guard
# (render.rs `capture_skipped_out` gated_null branch). Entry-granularity, so
# it joins `entry_skips` as a lane-oracle item — never `discovery_skips`.
UNKNOWN_NULL_SKIP = {"name": "unknown", "reason": "null pointer"}
# Both walks publish the provider's two tables, so every walked surface is
# doubled; the unwalked one is a single scan-side record.
G1_SURFACES = Counter({("full", 68): 2, ("full", 92): 2, ("not_walked", 0): 1})
LEGACY_SURFACES = Counter({("full", 68): 1})
# `p11scope_ebpf_common::MAX_SLOTS` (src/discovery/scan.rs, plan:83): the
# release attach ceiling a whole-module capacity refusal is taken against.
MAX_SLOTS = 2112
# `shared_scope_reserve(MAX_SLOTS)` (src/plan.rs): a quarter of the budget,
# never under one whole 3.2 function list.
SHARED_SCOPE_RESERVE = max(MAX_SLOTS * 25 // 100, 104)
# `SlotSizing` (src/capacity.rs): the host-sized Detailed ceiling
# disclosure, present only when the STATS budget trimmed the compiled
# ceiling. The mirror pins the release (wide-detailed-2112) ABI geometry
# the Rust twins pin in
# `stats_cost_pins_the_abi_sizes_and_matches_detailed_accounting`:
# SlotStats 296 bytes, RvKey 16, RV value u64, RV_ENTRIES 8192.
SLOT_SIZING_KEYS = {
    "requested_slots", "effective_slots", "possible_cpus",
    "mem_total_bytes", "budget_bytes", "stats_bytes",
}
# Transient pin-omission settlement fix1: settled omissions publish as
# proof notes (`evidence.pin_omission_notes`, render.rs
# `PinOmissionNote`). Present if and only if an omission settled;
# absent, never null, otherwise. Each note names the healed object,
# the omission window, and the per-module loss counts at both ends.
PIN_OMISSION_NOTE_KEYS = {
    "kind", "path", "dev", "ino", "sha256",
    "omitted_ns", "rejoined_ns", "settled_ns", "duration_ns",
    "module_entries_skipped_at_omission", "module_entries_skipped_at_settle",
    "module_history_skips_at_omission", "module_history_skips_at_settle",
    "module_refused_at_omission", "module_refused_at_settle",
    "module_lowered_at_omission", "module_lowered_at_settle",
}
# View-collapse fix1: the initial deep-scan selection counted gap
# (`evidence.deep_scan_selection`, render.rs `DeepScanSelection`).
# Present only over the cap; absent, never null, under it. Counts
# only: user processes seen (kernel threads excluded), retained
# deep-scanned views, unselected same-shape-covered processes, and
# the configured scan cap.
DEEP_SCAN_SELECTION_KEYS = {
    "processes", "deep_scanned", "shape_covered", "scan_cap",
}
# Zero-byte snapshot: the complete per-class discovery retry breakdown
# (`evidence.discovery_retry_classes`, render.rs `Evidence`). Present if
# and only if discovery retried at least one view; absent, never null,
# otherwise. Keys are the six finite noise labels (src/discovery/noise.rs
# `DiscoveryNoiseClass::label`); values are the saturating u64 counts over
# the whole capture, strictly positive since only nonzero classes appear.
# Labels and counts are finite — the stderr first samples that may name
# target paths never reach this key. Counts only, never verdicts: the
# paired `skipped` rows carry the cause.
DISCOVERY_RETRY_CLASSES = {
    "process-ended", "maps-snapshot", "object-missing",
    "process-view", "stale-view", "other",
}
SLOT_STATS_BYTES = 296
SLOT_SIZING_RV_ENTRIES = 8192
SLOT_SIZING_RV_KEY_BYTES = 16
SLOT_SIZING_RV_VALUE_BYTES = 8
MIN_SIZED_SLOTS = 512
STATS_BUDGET_FLOOR_BYTES = 64 * 1024 * 1024
# What the installed libp11-kit really maps (Task 1.4, refreshed for the
# first-plan prefix): 67 static CK_FUNCTION_LIST_3_2 closure templates on
# the lane hosts, 104 entries each, ordinals 65/66 shared by all
# (67*102+2 = 6836 distinct targets). The reserve-capped heuristic prefix
# admits the leading 14 tables (any 14 share exactly the 2 family targets:
# 14*102+2 = 1430 distinct, 0 nulls); the other 53 spill as
# `discovery_uncorroborated_candidates` — evidence, never slots.
#
# Admitted p11-kit template families (audit F8): the 3.x (version, entries)
# combinations the version matrix declares — 92-entry 3.0/3.1, 104-entry
# 3.2. The lane qualifies whichever build is installed instead of pinning
# one provider version; every table in one capture must still share
# exactly one shape. A prefix of N tables of one shape attaches
# N*(entries-2)+2 distinct targets (the 2 family targets shared).
ADMITTED_PROXY_TABLE_SHAPES = {
    (3, 0): {"entries": 92},
    (3, 1): {"entries": 92},
    (3, 2): {"entries": 104},
}
# Admitted SoftHSM2 table versions: the installed SoftHSM2 build publishes
# its one table as 2.40 (Debian lane host) or 3.2 (Fedora lane host).
ADMITTED_SOFTHSM_VERSIONS = {(2, 40), (3, 2)}
# The installed build's shape, which the self-test fixture pins exactly.
# Live captures parse (N, M) from their own prefix record instead.
PROXY_TABLES = 67
PROXY_TABLE_ENTRIES = ADMITTED_PROXY_TABLE_SHAPES[(3, 2)]["entries"]
# The reserve-capped maximal prefix per admitted shape, pinned literally so
# the next ceiling change breaks the self-test instead of silently passing:
# 104-entry: 68+14*102+2 = 1498 <= 1584 < 1600 = 68+15*102+2;
# 92-entry: 68+16*90+2 = 1510 <= 1584 < 1600 = 68+17*90+2.
PROXY_PREFIX_TABLES = 14
PROXY_PREFIX_TABLES_92 = 16
PROXY_PREFIX_SLOTS = PROXY_PREFIX_TABLES * (PROXY_TABLE_ENTRIES - 2) + 2
PROXY_SPILL = PROXY_TABLES - PROXY_PREFIX_TABLES
PROXY_DECODED_ENTRIES = PROXY_SPILL * PROXY_TABLE_ENTRIES + PROXY_PREFIX_TABLES * 68
# `LEGACY_PREFIX_SLOTS` (src/discovery/scan.rs): a short accept decodes the
# known 68-entry prefix, never the declared layout.
SHORT_PREFIX_SLOTS = 68
# The prefix never takes the reserve (`shared_scope_reserve(2112)`): with
# the 68-slot backend admitted first, the prefix fills at most this many.
PROXY_PREFIX_CEILING = MAX_SLOTS - SHARED_SCOPE_RESERVE

SAFE_ALLOWANCES = {
    "semantic_capture_failures": 3,
    "unregistered_mechanisms": 2,
    "async_target_failures": 2,
    "async_orphans": 1,
    "orphan_ops": 3,
}
UNSAFE_ALLOWANCES = {
    "semantic_capture_failures": 7,
    "async_target_failures": 2,
    "async_orphans": 1,
    "orphan_ops": 3,
    "shape_decode_failures": 2,
}
G3_COUNTS = {
    "C_GetFunctionList": 1,
    "C_Initialize": 1,
    "C_Finalize": 1,
    "C_GetSlotList": 1,
    "C_OpenSession": 1,
    "C_CloseSession": 1,
    "C_GenerateRandom": 200000,
}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def digest_ok(carrier):
    """A whole-file SHA-256 is present and well-formed.

    `sha256` is `null` for an object this capture never pinned — an absence, not
    an empty digest — so the null must be rejected as a stated failure rather
    than crash the length check.
    """
    digest = carrier["sha256"]
    return isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) is not None


def build_id_ok(value):
    return value is None or (
        isinstance(value, str)
        and len(value) > 0
        and len(value) % 2 == 0
        and re.fullmatch(r"[0-9a-f]+", value) is not None
    )


def u64(value, *, positive=False):
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and (value > 0 if positive else value >= 0)
        and value <= U64_MAX
    )


def exact_equal(first, second):
    """Type-strict equality for evidence comparisons (no numeric tower).

    Plain ``==`` equates values JSON distinguishes: ``True == 1``,
    ``1.0 == 1``, ``{True} == {1}``. Every cross-row, agreement, and
    sibling comparison in this checker uses this helper instead, so a
    mistyped value can never pass by comparing equal to a valid one:

    - scalars are equal only when both type and value match: bool is
      never int, float is never int (NaN is unequal to everything,
      including itself — fail closed);
    - lists and tuples compare ordered element-wise and never equal
      each other;
    - mappings compare by exact key set plus recursive values, except
      that Counter-vs-Counter keeps multiset semantics: a missing key
      means an exact zero, while present keys and counts still compare
      type-strictly (bool is never int, even as a count);
      Counter-vs-plain-dict uses exact keys (universally tighten-only);
    - sets compare by exact membership (quadratic, but evidence sets
      are small).

    The helper is deliberately guard-free (no require/uint/assert, no
    bare guard calls) so the guard corpus tracks the comparisons that
    use it, not the helper itself.
    """
    if isinstance(first, bool) or isinstance(second, bool):
        return type(first) is type(second) and first == second
    if isinstance(first, list) or isinstance(second, list):
        return (
            isinstance(first, list)
            and isinstance(second, list)
            and len(first) == len(second)
            and all(
                exact_equal(a, b) for a, b in zip(first, second)
            )
        )
    if isinstance(first, tuple) or isinstance(second, tuple):
        return (
            isinstance(first, tuple)
            and isinstance(second, tuple)
            and len(first) == len(second)
            and all(
                exact_equal(a, b) for a, b in zip(first, second)
            )
        )
    if isinstance(first, dict) or isinstance(second, dict):
        if not (isinstance(first, dict) and isinstance(second, dict)):
            return False
        # Zero-tolerance only when BOTH sides are Counters (fix4 F7):
        # Counter-vs-plain-dict falls back to exact keys, keeping the
        # helper universally tighten-only. No reachable pair needs
        # cross-kind tolerance (Counter pairs are Counter-vs-Counter).
        if isinstance(first, Counter) and isinstance(second, Counter):
            return _counter_equal(first, second)
        if isinstance(first, Counter) or isinstance(second, Counter):
            first, second = dict(first), dict(second)
        if len(first) != len(second):
            return False
        for key in first:
            match = False
            for other in second:
                if exact_equal(key, other):
                    if not exact_equal(first[key], second[other]):
                        return False
                    match = True
                    break
            if not match:
                return False
        return True
    if isinstance(first, (set, frozenset)) or isinstance(
        second, (set, frozenset)
    ):
        if not (
            isinstance(first, (set, frozenset))
            and isinstance(second, (set, frozenset))
        ):
            return False
        if len(first) != len(second):
            return False
        unmatched = list(second)
        for item in first:
            for index, other in enumerate(unmatched):
                if exact_equal(item, other):
                    del unmatched[index]
                    break
            else:
                return False
        return True
    if isinstance(first, float) or isinstance(second, float):
        return type(first) is type(second) and first == second
    return type(first) is type(second) and first == second


def _counter_equal(first, second):
    """Counter multiset equality with type-strict keys and counts.

    Missing keys mean exact zero (standard Counter semantics, which
    valid agreements rely on); present keys pair by exact_equal, and
    counts compare by exact_equal (a bool count never equals an int).
    """
    unmatched = list(second.items())
    for key, count in first.items():
        for index, (other, other_count) in enumerate(unmatched):
            if exact_equal(key, other):
                if not exact_equal(count, other_count):
                    return False
                del unmatched[index]
                break
        else:
            if not exact_equal(count, 0):
                return False
    for _other, other_count in unmatched:
        if not exact_equal(other_count, 0):
            return False
    return True


# ---------------------------------------------------------------------------
# Product-schema boundary (fix5): the product's own committed schema is the
# single source of truth for document shape, enforced FIRST in every lane
# entry. Design (controller ruling 12-08 fix5):
#
# - SHAPE comes from docs/schema/observed-profile-v3.schema.json, loaded
#   here and enforced with scripts/json_schema.py (the repo's shared
#   2020-12 engine, strict=False: additionalProperties, required, types
#   and enums exactly as the product declares them). No parallel
#   hand-written schema: the top level and capture stay open (the
#   product emits undeclared keys such as start/end/caller), evidence
#   stays closed, function rows stay open-but-overlaid.
# - OVERLAYS type the fields the checker relies on that the product
#   schema leaves open. Each overlay is a JSON Schema fragment run
#   through the same engine; each table row carries the reason the
#   checker needs it. The mutation sweep neuters each overlay and
#   watches its per-row negatives flip to accept.
# - NO minimal mode: optionality comes only from the product schema
#   (plus the two out-of-scope forms below, each derived from it, never
#   a blanket escape). Nested identities stay exact: a present module
#   object carries dev/ino/sha256, never {}.
# - FORMS: v3 documents (the product schema + overlays); retained
#   v2-metrics documents (the product schema minus the keys the
#   retained shape predates, via HISTORICAL_DROPPED_EVIDENCE_KEYS and
#   HISTORICAL_COUNTERS — the same constants exact_evidence_keys uses,
#   never a parallel list); terminal trace bare evidence (the product
#   evidence node + the trace-only keys the schema scopes out).
# - The engine import and the schema load are LAZY (first boundary
#   call): the checker's import closure stays {_canary_emit} so every
#   existing staging contract holds; a stage missing the engine or the
#   schema fails closed at the first entry, never silently.
# - Past the boundary, lane logic sees validated records. Direct
#   fragment/inner calls bypass the boundary by contract (white-box
#   unit scope) and keep every exact check: value refinements the
#   schema also states stay downstream too, killed by direct-call
#   batteries where the boundary shadows them.
# ---------------------------------------------------------------------------

PRODUCT_SCHEMA_FILENAME = "observed-profile-v3.schema.json"


def product_schema_path():
    """The committed product schema this boundary enforces."""
    return (
        Path(__file__).resolve().parents[1]
        / "docs"
        / "schema"
        / PRODUCT_SCHEMA_FILENAME
    )


# Keys a retained v2-metrics document predates: the newer evidence
# objects plus the residual/verdict closures. The twin
# exact_evidence_keys(historical=True) subtracts this same set; the
# counter half of the retention is HISTORICAL_COUNTERS (same twin).
# Derived only from checker-owned constants, never a parallel list.
HISTORICAL_DROPPED_EVIDENCE_KEYS = frozenset(
    {
        "nest_suppressed",
        "scheduling",
        "active_slots",
        "semantic_key_budget",
        "unregistered_standard_layout_mechanisms",
        "kernel_control",
        "attach_backend",
        "object_capture",
        "ring_accounting",
    }
    | RESIDUAL_EVIDENCE_KEYS
    | VERDICT_CLASS_KEYS
)

# Overlay fragments (JSON Schema for the same engine; integer excludes
# bool, bounds are the checker's own U32/U64 ceilings).
_U64_FRAGMENT = {"type": "integer", "minimum": 0, "maximum": U64_MAX}
_U32_FRAGMENT = {"type": "integer", "minimum": 0, "maximum": U32_MAX}
_BOOL_FRAGMENT = {"type": "boolean"}
_DEV_PAIR_FRAGMENT = {
    "type": "array",
    "minItems": 2,
    "maxItems": 2,
    "items": _U64_FRAGMENT,
}
_MODULE_REF_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["dev", "ino", "sha256"],
    "properties": {
        "dev": _DEV_PAIR_FRAGMENT,
        "ino": _U64_FRAGMENT,
        "sha256": {"type": ["string", "null"]},
    },
}
# Plain JSON integer (bool-excluded by the engine): the pre-fix5 "int"
# leaves (table versions), which carry no u64 ceiling.
_INT_FRAGMENT = {"type": "integer"}
_STR_LIST_FRAGMENT = {"type": "array", "items": {"type": "string"}}
# Function target/ordinal identities (pre-fix5 function_target /
# function_ordinal): the product schema closes these nodes but leaves
# the device pair unbounded-arity and the offsets ceiling-free.
_TARGET_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["object", "file_offset"],
    "properties": {
        "object": {"anyOf": [{"type": "null"}, _MODULE_REF_FRAGMENT]},
        "file_offset": _U64_FRAGMENT,
    },
}
_ORDINAL_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["table_file_offset", "ordinal"],
    "properties": {
        "table_file_offset": {
            "anyOf": [_U64_FRAGMENT, {"type": "null"}]},
        "ordinal": _U64_FRAGMENT,
    },
}
# Discovery nested rows (pre-fix5 object_row / table_row / skip_row):
# the product schema leaves evidence.discovery a bare array, so the
# overlay carries the full row shapes the entries index.
_DISCOVERY_OBJECT_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["path", "dev", "ino", "sha256", "build_id", "sources",
                 "identity_source", "note"],
    "properties": {
        "path": {"type": "string"},
        "dev": _DEV_PAIR_FRAGMENT,
        "ino": _U64_FRAGMENT,
        "sha256": {"type": ["string", "null"]},
        "build_id": {"type": "string"},
        "sources": _STR_LIST_FRAGMENT,
        "identity_source": {"type": "string"},
        "note": {"type": ["string", "null"]},
    },
}
_DISCOVERY_TABLE_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["source", "version", "entries", "file_offset",
                 "linkage", "exports_agreeing"],
    "properties": {
        "source": {"type": "string"},
        "version": {
            "type": "array",
            "minItems": 2,
            "maxItems": 2,
            "items": _INT_FRAGMENT,
        },
        "entries": _U64_FRAGMENT,
        "file_offset": {"anyOf": [_U64_FRAGMENT, {"type": "null"}]},
        "linkage": {"type": "string"},
        "exports_agreeing": {
            "anyOf": [_U64_FRAGMENT, {"type": "null"}]},
    },
}
_DISCOVERY_SKIP_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["name", "reason"],
    "properties": {
        "name": {"type": "string"},
        "reason": {"type": "string"},
    },
}
# Prearm attachments (pre-fix5 prearm_watch / prearm_attach_point /
# prearm_window / prearm_loaded_by): optional discovery-row keys.
_PREARM_CHANGED_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["last_ok_ns", "detected_ns", "previous_ino"],
    "properties": {
        "last_ok_ns": _U64_FRAGMENT,
        "detected_ns": _U64_FRAGMENT,
        "previous_ino": _U64_FRAGMENT,
    },
}
_PREARM_WATCH_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["since_ns", "state"],
    "properties": {
        "since_ns": {"anyOf": [_U64_FRAGMENT, {"type": "null"}]},
        "state": {"type": "string"},
        "until_ns": _U64_FRAGMENT,
        "ended_by": {"type": "string"},
        "changed": _PREARM_CHANGED_FRAGMENT,
    },
}
_PREARM_ATTACH_POINT_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["file_offset", "attached_ns", "began_ns"],
    "properties": {
        "file_offset": _U64_FRAGMENT,
        "attached_ns": _U64_FRAGMENT,
        "began_ns": {"anyOf": [_U64_FRAGMENT, {"type": "null"}]},
    },
}
_PREARM_WINDOW_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["start_ns", "end_ns", "reason"],
    "properties": {
        "start_ns": _U64_FRAGMENT,
        "end_ns": _U64_FRAGMENT,
        "reason": {"type": "string"},
    },
}
_PREARM_LOADED_BY_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["exe", "exe_unknown_reason", "pre_attach_loads"],
    "properties": {
        "exe": {"type": ["string", "null"]},
        "exe_unknown_reason": {"type": ["string", "null"]},
        "pre_attach_loads": _U64_FRAGMENT,
    },
}
# Manifest fallback replacements (pre-fix5 module_ref): the product
# schema leaves replacement an open object; the entries match its
# identity triple against discovery rows.
_MANIFEST_REPLACEMENT_FRAGMENT = _MODULE_REF_FRAGMENT
# Uretprobe override (pre-fix5 uretprobe_override_row plus the
# exact_terminal_verdict twin): the product schema pins the flag
# const and the non-empty reason but leaves the object open, so an
# extra key would reach leaf entries that never run the downstream
# verdict check. The overlay restores the closed object; the const
# twins the checker's own URETPROBE_OVERRIDE_FLAG, never a literal.
_URETPROBE_OVERRIDE_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["flag", "reason"],
    "properties": {
        "flag": {"const": URETPROBE_OVERRIDE_FLAG},
        "reason": {"type": "string", "minLength": 1},
    },
}
# Lane rollup totals (pre-fix5 layer_totals): unmodeled by the
# product schema (open top level); presence-conditional below.
_LAYER_TOTAL_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["calls", "errors", "in_flight"],
    "properties": {
        "calls": _U64_FRAGMENT,
        "errors": _U64_FRAGMENT,
        "in_flight": _U64_FRAGMENT,
    },
}
# Suppressed same-provider firings carry no error or in-flight
# accounting: their opted-in total is exactly one u64 call count. The
# fragment owns the upper bound; the ceiling-table row is a
# defense-in-depth twin, never the only authority.
_LAYER_INTERNAL_TOTAL_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["calls"],
    "properties": {
        "calls": _U64_FRAGMENT,
    },
}
_LAYER_TOTALS_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["logical", "forwarding"],
    "properties": {
        "logical": _LAYER_TOTAL_FRAGMENT,
        "forwarding": _LAYER_TOTAL_FRAGMENT,
        "internal": _LAYER_INTERNAL_TOTAL_FRAGMENT,
        # Who made each call is not recorded: nothing is set aside.
        # Absent in documents written before the field.
        "made_by_recorded": {"const": False},
    },
}

# Function-row overlay: (field, fragment, required, reason). The
# product schema requires the 8-row core but leaves row items open
# and target/ordinal interiors ceiling-free; the producer emits every
# required field below unconditionally (render.rs FunctionOut: only
# initialization/unnamed_reasons are skip_serializing), and the
# entries index them directly (validate_object_canary_functions pins
# the full row key set; exact_module_ownership the owner relation),
# so a missing or mistyped field is a malformed row, never a sparse
# one. True fragments are product-typed (presence/closedness only).
_FUNCTION_ROW_OVERLAY_FIELDS = (
    ("names", True, True,
     "row key; the product schema requires and types it"),
    ("aliased", _BOOL_FRAGMENT, True,
     "exact_capture_modules compares it to len(names) > 1"),
    ("target", _TARGET_FRAGMENT, True,
     "exact_module_ownership + attribution index object/file_offset"),
    ("ordinals", {"type": "array", "items": _ORDINAL_FRAGMENT}, True,
     "exact_table_observation indexes table_file_offset/ordinal"),
    ("module", {"anyOf": [{"type": "null"}, _MODULE_REF_FRAGMENT]}, True,
     "owner identity for exact_module_ownership's exclusive relation; "
     "a present object is a full dev/ino/sha256 identity, never {}"),
    ("module_ambiguous", _BOOL_FRAGMENT, True,
     "exact_module_ownership's exclusive relation"),
    ("module_unresolved", _BOOL_FRAGMENT, True,
     "exact_module_ownership's exclusive relation + PARTIAL forcing"),
    ("calls", _U64_FRAGMENT, True,
     "exact_counter_function_timing + object ledger equality read u64"),
    ("errors", _U64_FRAGMENT, True,
     "validate_object_canary_functions object ledger equality"),
    ("pending_returns", _U64_FRAGMENT, True,
     "validate_object_canary_functions requires zero"),
    ("in_flight", _U64_FRAGMENT, True,
     "validate_object_canary_functions requires zero"),
    ("latency_ns", True, True,
     "presence only; shape stays product-typed (counts/timestamps/latency)"),
    ("rv_counts", {"type": "object", "additionalProperties": _U64_FRAGMENT},
     True,
     "validate_object_canary_functions full-width RV ledger equality"),
    ("rv_names", True, True,
     "presence only; shape stays product-typed (strmap)"),
    ("forwarding_layer", _BOOL_FRAGMENT, True,
     "validate_object_canary_functions requires False on owned rows"),
    ("unnamed_reasons", True, False,
     "conditional (unknown rows only); shape stays product-typed"),
    ("initialization", True, False,
     "conditional (C_Initialize rows only); shape stays product-typed"),
    ("internal_calls", True, False,
     "conditional (--count-internal-calls only); never added into calls; "
     "u64 by the ceiling table"),
)

# capture.modules[] overlay: (field, fragment, required, reason).
# The product schema rules modules as a bare array; the producer
# emits exactly these five keys per entry (render.rs
# capture_modules) and exact_capture_modules projects and agrees
# them positionally with evidence.discovery[].
_CAPTURE_MODULE_OVERLAY_FIELDS = (
    ("path", {"type": "string"}, True,
     "exact_capture_modules requires a path per entry"),
    ("dev", _DEV_PAIR_FRAGMENT, True,
     "identity pair; capture/discovery agreement + attribution index it"),
    ("ino", _U64_FRAGMENT, True,
     "identity; agreement + attribution index it"),
    ("sha256", {"type": ["string", "null"]}, True,
     "null only when nothing pinned; exact_module_row_identity"),
    ("build_id", {"type": ["string", "null"]}, True,
     "exact_full_identity reads it on pinned rows"),
)

# Discovery-row overlay: (field, fragment, required, reason). The
# product schema rules evidence.discovery as a bare array; discovery
# rows are the same producer struct as capture.modules (render.rs
# DiscoveredModule) plus linkage the entries index directly
# (sources, corroboration, tables, skips, objects, interfaces), so
# the full row shape stays exact here (pre-fix5 module_row).
_DISCOVERY_ROW_OVERLAY_FIELDS = (
    ("path", {"type": "string"}, True,
     "scan/manifest linkage + capture agreement read it"),
    ("dev", _DEV_PAIR_FRAGMENT, True,
     "identity pair; capture/discovery agreement + fallback matching"),
    ("ino", _U64_FRAGMENT, True,
     "identity; agreement + fallback matching"),
    ("sha256", {"type": ["string", "null"]}, True,
     "null only for learned-note minimal rows; exact_module_row_identity"),
    ("build_id", {"type": ["string", "null"]}, True,
     "exact_full_identity reads it on pinned rows"),
    ("sources", _STR_LIST_FRAGMENT, True,
     "exact_scan_observation indexes the source set"),
    ("objects", {"type": "array",
                 "items": _DISCOVERY_OBJECT_FRAGMENT}, True,
     "attribution matches object identities against these rows"),
    ("tables", {"type": "array",
                "items": _DISCOVERY_TABLE_FRAGMENT}, True,
     "exact_table_observation indexes source/version/entries"),
    ("corroborated", _BOOL_FRAGMENT, True,
     "exact_scan_observation compares it to the corroboration set"),
    ("corroboration", _STR_LIST_FRAGMENT, True,
     "exact_scan_observation indexes the corroborating sources"),
    ("skipped", {"type": "array",
                 "items": _DISCOVERY_SKIP_FRAGMENT}, True,
     "exact_canary_discovery_skips indexes name/reason pairs"),
    ("interfaces", _U64_FRAGMENT, False,
     "present on interfaced rows; exact scan agreement reads u64"),
    ("watch", _PREARM_WATCH_FRAGMENT, False,
     "present on watched rows; prearm windows index since/state"),
    ("attached_at_ns", {"anyOf": [_U64_FRAGMENT, {"type": "null"}]},
     False,
     "present on attached rows; prearm timing reads u64"),
    ("first_attached_at_ns", _U64_FRAGMENT, False,
     "present on attached rows; prearm timing reads u64"),
    ("first_attach_points",
     {"type": "array", "items": _PREARM_ATTACH_POINT_FRAGMENT}, False,
     "present on attached rows; prearm points index offsets"),
    ("unobserved_windows",
     {"type": "array", "items": _PREARM_WINDOW_FRAGMENT}, False,
     "present on gapped rows; prearm windows index start/end"),
    ("coverage_retired_folded", _U64_FRAGMENT, False,
     "present on retired rows; the coverage fold reads u64"),
    ("first_loaded_by", _PREARM_LOADED_BY_FRAGMENT, False,
     "present on pre-attach rows; loader identity reads it"),
)

# Evidence additive overlay: terminal-trace keys the release oracle
# accepts that the product schema does not model (pinned by
# test_evidence_keys_match_oracle_closed_sets).
_CALLER_REASONS_OVERFLOW_FRAGMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["folded_lines", "folded_rows"],
    "properties": {
        "folded_lines": {"type": "integer", "minimum": 1,
                         "maximum": U64_MAX},
        "folded_rows": {"type": "integer", "minimum": 1,
                        "maximum": U64_MAX},
    },
}

# Evidence additive keys: the single inventory of schema-absent
# keys the oracle accepts (key, fragment, terminal_required, reason).
# All of them are terminal-only: caller_reasons_overflow is the trace
# terminal's caller fold, and the five trace keys ride terminal-trace
# evidence (validate_canary trace lanes index them directly; the
# product schema scopes terminal traces out, so this table is their
# only contract). Live documents carrying one are refused, mirroring
# exact_evidence_keys.
_BOUNDARY_ADDITIVE = (
    ("caller_reasons_overflow",
     _CALLER_REASONS_OVERFLOW_FRAGMENT, False,
     "the trace terminal's caller fold"),
    ("privacy_mode", {"type": "string"}, True,
     "validate_canary trace lanes compare it to the lane policy"),
    ("capture_aborted", {"type": "null"}, True,
     "trace-result fusion requires None beside proven drain"),
    ("final_drain", _BOOL_FRAGMENT, True,
     "trace-result fusion"),
    ("counters_available", _BOOL_FRAGMENT, True,
     "validate_canary trace lanes require True"),
    ("trace_truncated", _BOOL_FRAGMENT, True,
     "trace lanes require False"),
)

# Schema-absent additive keys the oracle accepts (test_evidence_keys_
# match_oracle_closed_sets pins the schema side): the terminal evidence
# node allows exactly these (untyped there; the overlay validators type
# them). Derived from the single table above; the derivation is
# pinned by the boundary suite.
_TERMINAL_EVIDENCE_ADDITIVE_KEYS = frozenset(
    key for key, _, _, _ in _BOUNDARY_ADDITIVE
)
_TRACE_KEY_NAMES = frozenset(
    key for key, _, terminal_required, _ in _BOUNDARY_ADDITIVE
    if terminal_required
)

# U64 ceiling paths: every pre-fix5 u64 leaf the committed
# product schema types as an integer without a maximum ("[]" steps
# every list item, "{}" every map value; the inventory test pins both
# directions against the committed schema), plus the exact overlay-only
# producer surfaces the boundary suite names separately. Derived from
# the pre-fix5 evidence_types u64 twins; product-maxed and stale leaves
# are listed in the boundary suite inventory test, not here.
_U64_CEILING_PATHS = (
    ('capture', 'drain_interval_ms'),  # capture twin
    ('capture', 'ring_bytes'),  # capture twin
    ('functions', '[]', 'internal_calls'),
    ('layer_totals', 'internal', 'calls'),
    ('evidence', 'abi_refusals'),
    ('evidence', 'active_slots'),
    ('evidence', 'async_duplicates'),
    ('evidence', 'async_evictions'),
    ('evidence', 'async_orphans'),
    ('evidence', 'async_target_failures'),
    ('evidence', 'attach_gap_ms'),
    ('evidence', 'attached_probes'),
    ('evidence', 'auth_state_ambiguities'),
    ('evidence', 'cgroup_scope_failures'),
    ('evidence', 'counted_until_ns'),
    ('evidence', 'coverage_retired_slots'),
    ('evidence', 'discovery_conflicts'),
    ('evidence', 'discovery_read_failures'),
    ('evidence', 'discovery_ring_loss'),
    ('evidence', 'discovery_state_failures'),
    ('evidence', 'discovery_truncated'),
    ('evidence', 'discovery_uncorroborated'),
    ('evidence', 'discovery_uncorroborated_candidates'),
    ('evidence', 'event_loss'),
    ('evidence', 'fork_state_ambiguities'),
    ('evidence', 'handoff_child_pid'),
    ('evidence', 'in_flight_at_end'),
    ('evidence', 'learned_cap_skipped'),
    ('evidence', 'learned_event_loss'),
    ('evidence', 'learned_proof_gaps'),
    ('evidence', 'learned_staged_files'),
    ('evidence', 'malformed_records'),
    ('evidence', 'mechanism_id_overflow'),
    ('evidence', 'member_stop_attached'),
    ('evidence', 'member_stop_unattached'),
    ('evidence', 'module_ambiguous'),
    ('evidence', 'module_unresolved_counted_slots'),
    ('evidence', 'module_unresolved_slots'),
    ('evidence', 'multi_rebuild_gaps'),
    ('evidence', 'nest_suppressed'),
    ('evidence', 'nest_untracked'),
    ('evidence', 'operation_state_imports'),
    ('evidence', 'orphan_ops'),
    ('evidence', 'pause_attempts'),
    ('evidence', 'pause_confirmed'),
    ('evidence', 'pause_engine_incomplete_retirements'),
    ('evidence', 'pause_partial'),
    ('evidence', 'pause_unavailable'),
    ('evidence', 'pending_at_end'),
    ('evidence', 'pid_descendant_gaps'),
    ('evidence', 'pid_descendant_gaps_admitted'),
    ('evidence', 'process_tracking_evictions'),
    ('evidence', 'process_tracking_failures'),
    ('evidence', 'process_tracking_fallbacks'),
    ('evidence', 'run_tree_handed_back'),
    ('evidence', 'rv_update_failures'),
    ('evidence', 'scan_ms'),
    ('evidence', 'semantic_capture_failures'),
    ('evidence', 'semantic_history_drops'),
    ('evidence', 'semantic_key_budget'),
    ('evidence', 'semantic_state_drops'),
    ('evidence', 'semantic_unverified_slots'),
    ('evidence', 'session_cancel_ambiguities'),
    ('evidence', 'session_cancel_unknown_flags'),
    ('evidence', 'shape_decode_failures'),
    ('evidence', 'shape_decode_total_failures'),
    ('evidence', 'slots'),
    ('evidence', 'start_insert_failures'),
    ('evidence', 'state_reconciliations'),
    ('evidence', 'table_entries'),
    ('evidence', 'task_uprobe_link_losses'),
    ('evidence', 'template_tail_failures'),
    ('evidence', 'unmatched_closes'),
    ('evidence', 'unmatched_returns'),
    ('evidence', 'unprotected_live_windows'),
    ('evidence', 'unpublished_mechanisms'),
    ('evidence', 'unregistered_mechanisms'),
    ('evidence', 'unregistered_standard_layout_mechanisms'),
    ('evidence', 'vendor_interfaces'),
    # --- deep_scan_selection ---
    ('evidence', 'deep_scan_selection', 'deep_scanned'),
    ('evidence', 'deep_scan_selection', 'processes'),
    ('evidence', 'deep_scan_selection', 'scan_cap'),
    ('evidence', 'deep_scan_selection', 'shape_covered'),
    # --- excluded_modules ---
    ('evidence', 'excluded_modules', '[]', 'dev'),
    ('evidence', 'excluded_modules', '[]', 'ino'),
    ('evidence', 'excluded_modules', '[]', 'processes'),
    # --- gap_classes ---
    ('evidence', 'gap_classes', 'open_calls'),
    # --- gap_exe_hints ---
    ('evidence', 'gap_exe_hints', 'links_pkcs11_loader'),
    ('evidence', 'gap_exe_hints', 'links_provider'),
    ('evidence', 'gap_exe_hints', 'no_static_link_within_scope'),
    ('evidence', 'gap_exe_hints', 'unknown'),
    # --- gap_exit_mappings ---
    ('evidence', 'gap_exit_mappings', 'mapped'),
    ('evidence', 'gap_exit_mappings', 'unknown'),
    # --- interface_selection ---
    ('evidence', 'interface_selection', 'inventory_surfaces', '[]', 'module'),
    ('evidence', 'interface_selection', 'inventory_surfaces', '[]', 'ordinal'),
    ('evidence', 'interface_selection', 'providers', '[]', 'module'),
    ('evidence', 'interface_selection', 'standard_exports', '[]', 'module'),
    ('evidence', 'interface_selection', 'tuples', '[]', 'count'),
    ('evidence', 'interface_selection', 'tuples', '[]', 'inventory_matches', '[]', 'surface'),
    ('evidence', 'interface_selection', 'tuples', '[]', 'module'),
    ('evidence', 'interface_selection', 'tuples', '[]', 'request', 'flags'),
    ('evidence', 'interface_selection', 'tuples', '[]', 'rv'),
    # --- kernel_control ---
    ('evidence', 'kernel_control', 'identity_unavailable'),
    ('evidence', 'kernel_control', 'owner_admission_failures'),
    # --- loader_discovery ---
    ('evidence', 'loader_discovery', 'benign_hits'),
    ('evidence', 'loader_discovery', 'dlopen_timing', 'known_pre_relocation'),
    ('evidence', 'loader_discovery', 'dlopen_timing', 'none'),
    ('evidence', 'loader_discovery', 'dlopen_timing', 'pause_protected'),
    ('evidence', 'loader_discovery', 'dlopen_timing', 'qualified_pre_constructor'),
    ('evidence', 'loader_discovery', 'dlopen_timing', 'unproven'),
    ('evidence', 'loader_discovery', 'hits'),
    ('evidence', 'loader_discovery', 'initial_set_capture', 'eligible'),
    ('evidence', 'loader_discovery', 'initial_set_capture', 'none'),
    ('evidence', 'loader_discovery', 'initial_set_capture', 'pause_protected'),
    ('evidence', 'loader_discovery', 'initial_set_timing', 'known_pre_relocation'),
    ('evidence', 'loader_discovery', 'initial_set_timing', 'none'),
    ('evidence', 'loader_discovery', 'initial_set_timing', 'pause_protected'),
    ('evidence', 'loader_discovery', 'initial_set_timing', 'qualified_pre_constructor'),
    ('evidence', 'loader_discovery', 'initial_set_timing', 'unproven'),
    ('evidence', 'loader_discovery', 'state_read_failures'),
    ('evidence', 'loader_discovery', 'strategies', 'debug_state_every_hit'),
    ('evidence', 'loader_discovery', 'strategies', 'dlopen_return'),
    ('evidence', 'loader_discovery', 'strategies', 'unavailable'),
    # --- manifest_object_fallbacks ---
    ('evidence', 'manifest_object_fallbacks', '[]', 'manifest'),
    # --- pin_omission_notes ---
    ('evidence', 'pin_omission_notes', '[]', 'dev', '[]'),
    ('evidence', 'pin_omission_notes', '[]', 'duration_ns'),
    ('evidence', 'pin_omission_notes', '[]', 'ino'),
    ('evidence', 'pin_omission_notes', '[]', 'module_entries_skipped_at_omission'),
    ('evidence', 'pin_omission_notes', '[]', 'module_entries_skipped_at_settle'),
    ('evidence', 'pin_omission_notes', '[]', 'module_history_skips_at_omission'),
    ('evidence', 'pin_omission_notes', '[]', 'module_history_skips_at_settle'),
    ('evidence', 'pin_omission_notes', '[]', 'omitted_ns'),
    ('evidence', 'pin_omission_notes', '[]', 'rejoined_ns'),
    ('evidence', 'pin_omission_notes', '[]', 'settled_ns'),
    # --- ring_accounting ---
    ('evidence', 'ring_accounting', '{}', 'consumed'),
    ('evidence', 'ring_accounting', '{}', 'dropped'),
    ('evidence', 'ring_accounting', '{}', 'produced'),
    ('evidence', 'ring_accounting', '{}', 'still_queued'),
    ('evidence', 'ring_accounting', '{}', 'unexplained'),
    # --- scheduling ---
    ('evidence', 'scheduling', 'capture_discovery_loss'),
    ('evidence', 'scheduling', 'capture_event_loss'),
    ('evidence', 'scheduling', 'detach_discovery_loss'),
    ('evidence', 'scheduling', 'detach_event_loss'),
    ('evidence', 'scheduling', 'discovery_deferrals'),
    ('evidence', 'scheduling', 'drain_budget_exhaustions'),
    ('evidence', 'scheduling', 'drain_repolls'),
    ('evidence', 'scheduling', 'inter_drain_gap', 'max_ms'),
    ('evidence', 'scheduling', 'inter_drain_gap', 'p50_ms'),
    ('evidence', 'scheduling', 'inter_drain_gap', 'p99_ms'),
    ('evidence', 'scheduling', 'inter_drain_gap', 'samples'),
    ('evidence', 'scheduling', 'longest_op', 'duration_ms'),
    ('evidence', 'scheduling', 'max_inter_drain_gap_ms'),
    ('evidence', 'scheduling', 'newcomer_queue', 'admitted'),
    ('evidence', 'scheduling', 'newcomer_queue', 'admitted_unknown'),
    ('evidence', 'scheduling', 'newcomer_queue', 'dropped'),
    ('evidence', 'scheduling', 'newcomer_queue', 'dropped_unknown'),
    ('evidence', 'scheduling', 'newcomer_queue', 'marks_dropped'),
    ('evidence', 'scheduling', 'newcomer_queue', 'max_admitted_age_ms'),
    ('evidence', 'scheduling', 'newcomer_queue', 'max_dropped_age_ms'),
    ('evidence', 'scheduling', 'newcomer_queue', 'mean_admitted_age_ms'),
    ('evidence', 'scheduling', 'newcomer_queue', 'oldest_pending_age_ms'),
    ('evidence', 'scheduling', 'newcomer_queue', 'pending'),
    ('evidence', 'scheduling', 'phase_mono_ns', 'attach_mono_ns'),
    ('evidence', 'scheduling', 'phase_mono_ns', 'loop_end_mono_ns'),
    ('evidence', 'scheduling', 'phase_mono_ns', 'loop_start_mono_ns'),
    ('evidence', 'scheduling', 'phase_ms', 'detach'),
    ('evidence', 'scheduling', 'phase_ms', 'discovery'),
    ('evidence', 'scheduling', 'phase_ms', 'discovery_terminal'),
    ('evidence', 'scheduling', 'phase_ms', 'drain'),
    ('evidence', 'scheduling', 'phase_ms', 'maps'),
    ('evidence', 'scheduling', 'phase_ms', 'render'),
    ('evidence', 'scheduling', 'resource', 'end', 'read_bytes'),
    ('evidence', 'scheduling', 'resource', 'end', 'rss_kb'),
    ('evidence', 'scheduling', 'resource', 'end', 'stime_ms'),
    ('evidence', 'scheduling', 'resource', 'end', 'utime_ms'),
    ('evidence', 'scheduling', 'resource', 'end', 'write_bytes'),
    ('evidence', 'scheduling', 'resource', 'last_periodic', 'read_bytes'),
    ('evidence', 'scheduling', 'resource', 'last_periodic', 'rss_kb'),
    ('evidence', 'scheduling', 'resource', 'last_periodic', 'stime_ms'),
    ('evidence', 'scheduling', 'resource', 'last_periodic', 'utime_ms'),
    ('evidence', 'scheduling', 'resource', 'last_periodic', 'write_bytes'),
    ('evidence', 'scheduling', 'resource', 'max_rss_kb'),
    ('evidence', 'scheduling', 'resource', 'readiness', 'read_bytes'),
    ('evidence', 'scheduling', 'resource', 'readiness', 'rss_kb'),
    ('evidence', 'scheduling', 'resource', 'readiness', 'stime_ms'),
    ('evidence', 'scheduling', 'resource', 'readiness', 'utime_ms'),
    ('evidence', 'scheduling', 'resource', 'readiness', 'write_bytes'),
    ('evidence', 'scheduling', 'resource', 'samples'),
    ('evidence', 'scheduling', 'resource', 'start', 'read_bytes'),
    ('evidence', 'scheduling', 'resource', 'start', 'rss_kb'),
    ('evidence', 'scheduling', 'resource', 'start', 'stime_ms'),
    ('evidence', 'scheduling', 'resource', 'start', 'utime_ms'),
    ('evidence', 'scheduling', 'resource', 'start', 'write_bytes'),
    ('evidence', 'scheduling', 'sink_dropped_bytes'),
    ('evidence', 'scheduling', 'sink_stall_ms'),
    ('evidence', 'scheduling', 'sink_timeouts'),
    ('evidence', 'scheduling', 'stage_invocations', 'attach'),
    ('evidence', 'scheduling', 'stage_invocations', 'bind'),
    ('evidence', 'scheduling', 'stage_invocations', 'cleanup'),
    ('evidence', 'scheduling', 'stage_invocations', 'drain'),
    ('evidence', 'scheduling', 'stage_invocations', 'merge'),
    ('evidence', 'scheduling', 'stage_invocations', 'pin'),
    ('evidence', 'scheduling', 'stage_invocations', 'plan'),
    ('evidence', 'scheduling', 'stage_invocations', 'projection'),
    ('evidence', 'scheduling', 'stage_invocations', 'scan'),
    ('evidence', 'scheduling', 'stage_ms', 'attach'),
    ('evidence', 'scheduling', 'stage_ms', 'bind'),
    ('evidence', 'scheduling', 'stage_ms', 'cleanup'),
    ('evidence', 'scheduling', 'stage_ms', 'drain'),
    ('evidence', 'scheduling', 'stage_ms', 'merge'),
    ('evidence', 'scheduling', 'stage_ms', 'pin'),
    ('evidence', 'scheduling', 'stage_ms', 'plan'),
    ('evidence', 'scheduling', 'stage_ms', 'projection'),
    ('evidence', 'scheduling', 'stage_ms', 'scan'),
    ('evidence', 'scheduling', 'stage_unknown_clock'),
    ('evidence', 'scheduling', 'tail_publishes'),
    ('evidence', 'scheduling', 'tail_skips'),
    # --- surfaces ---
    ('evidence', 'surfaces', '[]', 'functions'),
    # --- target_exec_hints ---
    ('evidence', 'target_exec_hints', 'links_pkcs11_loader'),
    ('evidence', 'target_exec_hints', 'links_provider'),
    ('evidence', 'target_exec_hints', 'no_static_link_within_scope'),
    ('evidence', 'target_exec_hints', 'unknown'),
)

_BOUNDARY_VALIDATORS = None


def _boundary_setup():
    """Shared boundary validators for the three forms, built once lazily.

    Returns the validators dict: "v3" (the product schema as declared),
    "historical" (the product schema minus the retained shape's drops),
    "evidence" (the product evidence node, self-contained with $defs,
    for terminal trace bare evidence), plus overlay validators. A stage
    missing the engine or the schema raises here — fail closed at the
    first entry, never silently.
    """
    global _BOUNDARY_VALIDATORS
    if _BOUNDARY_VALIDATORS is not None:
        return _BOUNDARY_VALIDATORS
    import json_schema

    path = product_schema_path()
    schema = json_schema.load_schema(path)
    validators = {"v3": json_schema.Validator(schema, path)}
    historical = copy.deepcopy(schema)
    historical["properties"]["schema"] = {"enum": [HISTORICAL_METRICS_SCHEMA]}
    capture = historical["properties"]["capture"]
    capture["required"] = [
        key for key in capture["required"] if key != "scope"
    ]
    evidence = historical["properties"]["evidence"]
    dropped = set(HISTORICAL_DROPPED_EVIDENCE_KEYS) | (
        set(COUNTERS) - set(HISTORICAL_COUNTERS)
    )
    evidence["required"] = [
        key for key in evidence["required"] if key not in dropped
    ]
    for branch in historical["allOf"]:
        then = branch.get("then")
        if not isinstance(then, dict):
            continue
        node = then.get("properties", {}).get("schema", {})
        if isinstance(node, dict) and node.get("const") == METRICS_SCHEMA:
            then["properties"]["schema"] = {"const": HISTORICAL_METRICS_SCHEMA}
    validators["historical"] = json_schema.Validator(historical, path)
    node = copy.deepcopy(schema["properties"]["evidence"])
    node["$defs"] = copy.deepcopy(schema["$defs"])
    for key in _TERMINAL_EVIDENCE_ADDITIVE_KEYS:
        node["properties"][key] = True
    validators["evidence"] = json_schema.Validator(node, path)
    validators["function_row"] = json_schema.Validator(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                field for field, _, wanted, _ in _FUNCTION_ROW_OVERLAY_FIELDS
                if wanted
            ],
            "properties": {
                field: fragment
                for field, fragment, _, _ in _FUNCTION_ROW_OVERLAY_FIELDS
            },
        },
        path,
    )
    validators["capture_module"] = json_schema.Validator(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                field for field, _, wanted, _ in _CAPTURE_MODULE_OVERLAY_FIELDS
                if wanted
            ],
            "properties": {
                field: fragment
                for field, fragment, _, _ in _CAPTURE_MODULE_OVERLAY_FIELDS
            },
        },
        path,
    )
    validators["discovery_row"] = json_schema.Validator(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                field for field, _, wanted, _ in _DISCOVERY_ROW_OVERLAY_FIELDS
                if wanted
            ],
            "properties": {
                field: fragment
                for field, fragment, _, _ in _DISCOVERY_ROW_OVERLAY_FIELDS
            },
        },
        path,
    )
    additive = {
        key: fragment
        for key, fragment, _, _ in _BOUNDARY_ADDITIVE
    }
    validators["caller_reasons_overflow"] = json_schema.Validator(
        additive["caller_reasons_overflow"], path
    )
    validators["trace"] = json_schema.Validator(
        {
            "type": "object",
            "required": [
                key for key, _, terminal_required, _
                in _BOUNDARY_ADDITIVE
                if terminal_required
            ],
            "properties": {
                key: fragment
                for key, fragment, terminal_required, _
                in _BOUNDARY_ADDITIVE
                if terminal_required
            },
        },
        path,
    )
    validators["manifest_replacement"] = json_schema.Validator(
        _MANIFEST_REPLACEMENT_FRAGMENT, path
    )
    validators["layer_totals"] = json_schema.Validator(
        _LAYER_TOTALS_FRAGMENT, path
    )
    validators["uretprobe_override"] = json_schema.Validator(
        _URETPROBE_OVERRIDE_FRAGMENT, path
    )
    _BOUNDARY_VALIDATORS = validators
    return validators


def _refuse_boundary(errors):
    """Refuse the collected schema/overlay violations, naming them all
    (a mutant unguarding the CLI must still leak the planted value)."""
    detail = "; ".join(errors) if errors else "clean"
    require(
        not errors,
        f"evidence-boundary: {detail}",
    )


def _overlay_errors(validator, instance, path):
    """Overlay violations with document-rooted paths (one require guards
    them all in _refuse_boundary; per-field killing is the overlay
    mutation sweep's job)."""
    out = []
    for error in validator.validate(instance):
        if error.startswith("$"):
            out.append(f"{path}{error[1:]}")
        else:
            out.append(f"{path}: {error}")
    return out


def _overlay_discovery_errors(validators, evidence, root):
    """Discovery row-shape violations (the schema's bare array)."""
    errors = []
    discovery = (
        evidence.get("discovery") if isinstance(evidence, dict) else None
    )
    if isinstance(discovery, list):
        for index, row in enumerate(discovery):
            errors += _overlay_errors(
                validators["discovery_row"],
                row,
                f"{root}.discovery[{index}]",
            )
    return errors


def _overlay_ceiling_values(node, steps):
    """Values at a ceiling path: ("key", "[]" every list item, "{}"
    every map value). Missing keys and mistyped carriers yield
    nothing: presence and shape belong to the product schema."""
    frontier = [(node, "")]
    for step in steps:
        descended = []
        for value, rendered in frontier:
            if step == "[]":
                if isinstance(value, list):
                    for index, item in enumerate(value):
                        descended.append(
                            (item, f"{rendered}[{index}]"))
            elif step == "{}":
                if isinstance(value, dict):
                    for key in sorted(value, key=repr):
                        descended.append(
                            (value[key], f"{rendered}.{key}"))
            elif isinstance(value, dict) and step in value:
                descended.append(
                    (value[step], f"{rendered}.{step}"))
        frontier = descended
        if not frontier:
            return
    for value, rendered in frontier:
        yield rendered, value


def _overlay_ceiling_errors(node, bare):
    """U64 ceiling violations (the schema's unbounded integers). An
    int outside 0..U64_MAX and any bool fail; every other shape is
    the product schema's to refuse (nulls on nullable leaves stay
    valid). Bare evidence re-roots evidence paths at "$"."""
    errors = []
    for path in _U64_CEILING_PATHS:
        if bare:
            if not path or path[0] != "evidence":
                continue
            steps = path[1:]
        else:
            steps = path
        for rendered, value in _overlay_ceiling_values(node, steps):
            if isinstance(value, bool):
                errors.append(
                    f"${rendered}: want u64, got {value!r}")
            elif isinstance(value, int) and not 0 <= value <= U64_MAX:
                errors.append(
                    f"${rendered}: want u64, got {value!r}")
    return errors


def _overlay_manifest_replacement_errors(validators, evidence, root):
    """Manifest replacement violations (the schema's open object)."""
    errors = []
    fallbacks = (
        evidence.get("manifest_object_fallbacks")
        if isinstance(evidence, dict) else None
    )
    if isinstance(fallbacks, list):
        for index, row in enumerate(fallbacks):
            replacement = (
                row.get("replacement")
                if isinstance(row, dict) else None
            )
            if replacement is not None:
                errors += _overlay_errors(
                    validators["manifest_replacement"],
                    replacement,
                    f"{root}.manifest_object_fallbacks[{index}]"
                    ".replacement",
                )
    return errors


def _overlay_uretprobe_errors(validators, evidence, root):
    """Uretprobe override violations (the schema's open object): null
    stays valid, a present object must be exactly {flag, reason}."""
    override = (
        evidence.get("uretprobe_override")
        if isinstance(evidence, dict) else None
    )
    if override is None:
        return []
    return _overlay_errors(
        validators["uretprobe_override"],
        override,
        f"{root}.uretprobe_override",
    )


def _overlay_document_errors(validators, document):
    """Overlay violations for a full document: u64 ceilings, function
    rows, capture modules, discovery rows, manifest replacements,
    layer totals, uretprobe_override, and slot_sizing. Safe access only (a malformed top
    shape is already a schema error). Terminal-only keys on a live
    document die on the closed evidence node, mirroring
    exact_evidence_keys."""
    errors = []
    if isinstance(document, dict):
        errors += _overlay_ceiling_errors(document, False)
    functions = (
        document.get("functions") if isinstance(document, dict) else None
    )
    if isinstance(functions, list):
        for index, row in enumerate(functions):
            errors += _overlay_errors(
                validators["function_row"], row, f"$.functions[{index}]"
            )
    capture = document.get("capture") if isinstance(document, dict) else None
    modules = capture.get("modules") if isinstance(capture, dict) else None
    if isinstance(modules, list):
        for index, module in enumerate(modules):
            errors += _overlay_errors(
                validators["capture_module"],
                module,
                f"$.capture.modules[{index}]",
            )
    evidence = (
        document.get("evidence") if isinstance(document, dict) else None
    )
    if isinstance(evidence, dict):
        errors += _overlay_discovery_errors(
            validators, evidence, "$.evidence"
        )
        errors += _overlay_manifest_replacement_errors(
            validators, evidence, "$.evidence"
        )
        errors += _overlay_uretprobe_errors(
            validators, evidence, "$.evidence"
        )
    if isinstance(document, dict) and "layer_totals" in document:
        errors += _overlay_errors(
            validators["layer_totals"],
            document["layer_totals"],
            "$.layer_totals",
        )
    return errors


def require_v3_document(document):
    """Boundary: a live v3 profile/metrics document (schema + overlays)."""
    validators = _boundary_setup()
    errors = validators["v3"].validate(document)
    errors += _overlay_document_errors(validators, document)
    _refuse_boundary(errors)


def require_historical_document(document):
    """Boundary: a retained v2-metrics document (derived form + overlays)."""
    validators = _boundary_setup()
    errors = validators["historical"].validate(document)
    errors += _overlay_document_errors(validators, document)
    _refuse_boundary(errors)


def require_terminal_evidence(evidence):
    """Boundary: bare terminal-trace evidence (evidence node + overlays)."""
    validators = _boundary_setup()
    errors = validators["evidence"].validate(evidence)
    if isinstance(evidence, dict):
        errors += _overlay_ceiling_errors(evidence, True)
        errors += _overlay_discovery_errors(validators, evidence, "$")
        errors += _overlay_manifest_replacement_errors(
            validators, evidence, "$")
        errors += _overlay_uretprobe_errors(validators, evidence, "$")
        errors += _overlay_errors(validators["trace"], evidence, "$")
        if "caller_reasons_overflow" in evidence:
            errors += _overlay_errors(
                validators["caller_reasons_overflow"],
                evidence["caller_reasons_overflow"],
                "$.caller_reasons_overflow",
            )
    _refuse_boundary(errors)


def require_typed_entry(document):
    """Boundary dispatch: v3 vs retained-historical vs terminal-trace.

    Documents route by their schema tag (an unknown tag routes to the
    v3 form and dies on its enum, naming the tag); bare evidence and
    malformed top shapes route to the terminal-evidence form and die
    there with a named path. No minimal mode: every form requires its
    full contract.
    """
    tag = document.get("schema") if isinstance(document, dict) else None
    if tag == HISTORICAL_METRICS_SCHEMA:
        require_historical_document(document)
    elif (
        isinstance(document, dict)
        and "schema" in document
        and "evidence" in document
    ):
        require_v3_document(document)
    else:
        require_terminal_evidence(document)


def exact_active_slots_bound(evidence):
    """active_slots is the plan's current active set (U-14), not
    capture-lifetime history: it can legitimately be 0 (a scan-only target's
    ordinary exit) but must never exceed the allocated `slots` it is drawn
    from — every lane, every document. `slots` is type-checked first so a
    malformed `slots` fails with a stated reason here instead of a raw
    TypeError from the `<=` comparison below. One helper, called from every
    path that validates a live document (`exact_evidence_keys`,
    `exact_common`, `exact_active_to_empty`), so none of them can drift out
    of agreement or skip the check.
    """
    require(u64(evidence["slots"]), f"invalid slots: {evidence['slots']!r}")
    require(
        u64(evidence["active_slots"]),
        f"invalid active_slots: {evidence['active_slots']!r}",
    )
    require(
        evidence["active_slots"] <= evidence["slots"],
        f"active_slots ({evidence['active_slots']}) exceeds allocated "
        f"slots ({evidence['slots']})",
    )


def exact_keys(value, keys, label):
    require(isinstance(value, dict) and set(value) == set(keys), f"{label} key set: {value!r}")


def uint(value, maximum, label, *, positive=False):
    require(
        isinstance(value, int) and not isinstance(value, bool)
        and (value > 0 if positive else value >= 0) and value <= maximum,
        f"invalid {label}: {value!r}",
    )


def exact_selection_request(value, label):
    exact_keys(value, {"name", "version", "flags"}, label)
    require(value["name"] in SELECTION_NAME_CLASSES, f"invalid {label}.name: {value!r}")
    require(value["version"] in SELECTION_VERSION_CLASSES, f"invalid {label}.version: {value!r}")
    uint(value["flags"], U64_MAX, f"{label}.flags")


def exact_selection_result(value, label):
    """A result's flags word is read through caller-writable memory, so only
    its finite class is published (never the raw u64)."""
    exact_keys(value, {"name", "version", "flags"}, label)
    require(value["name"] in SELECTION_NAME_CLASSES, f"invalid {label}.name: {value!r}")
    require(value["version"] in SELECTION_VERSION_CLASSES, f"invalid {label}.version: {value!r}")
    require(
        isinstance(value["flags"], str) and value["flags"] in SELECTION_RESULT_FLAG_CLASSES,
        f"invalid {label}.flags class",
    )


def kernel_control_lossy(evidence):
    """Mirror of KernelControlEvidence::complete(): any halt, refusal or
    failure is observation loss. Documents that predate the object carry
    none, which is not a loss."""
    control = evidence.get("kernel_control")
    if control is None:
        return False
    return bool(control["capture_halted"] or control["owner_poison"]
                or control["owner_admission_failures"]
                or control["identity_unavailable"]
                or control["root_affiliation_failures"])


def exact_kernel_control(evidence):
    """Closed native-control shape; any halt/loss must be a concrete gap."""
    control = evidence["kernel_control"]
    exact_keys(control, KERNEL_CONTROL_KEYS, "kernel_control")
    for key in ("capture_halted", "identity_budget_exhausted"):
        require(control[key] is True or control[key] is False,
                f"invalid kernel_control.{key}")
    for key in ("owner_admission_failures", "identity_unavailable"):
        uint(control[key], U64_MAX, f"kernel_control.{key}")
    for key, vocabulary in (("owner_poison", OWNER_POISON_REASONS),
                            ("root_affiliation_failures", ROOT_FAILURE_REASONS)):
        reasons = control[key]
        require(isinstance(reasons, list)
                and all(isinstance(reason, str) and reason in vocabulary for reason in reasons)
                and reasons == sorted(set(reasons)),
                f"invalid kernel_control.{key}")
    require(exact_equal(control["capture_halted"], bool(control["owner_poison"])),
            "kernel_control.capture_halted disagrees with owner_poison")
    gap = (control["capture_halted"] or control["owner_admission_failures"]
           or control["identity_unavailable"] or control["root_affiliation_failures"])
    if gap:
        require(evidence["completeness"] == "PARTIAL"
                and evidence["verdict_detail"] == "concrete_gap",
                "kernel control loss must be a concrete PARTIAL gap")


def exact_attach_backend(backend, mechanisms, document, *, terminal=False):
    """DR-CLASSIC-PID0: the closed backend-selection disclosure."""
    exact_keys(backend, ATTACH_BACKEND_KEYS, "attach_backend")
    require(backend["selection"] in ATTACH_SELECTIONS, f"invalid attach selection: {backend!r}")
    fallback = backend["fallback"]
    require(
        fallback is None or (isinstance(fallback, str) and fallback and len(fallback) <= 1024
                             and "/" not in fallback),
        f"invalid attach fallback: {fallback!r}",
    )
    require(fallback is None or backend["selection"] == "auto",
            f"only auto falls back: {backend!r}")
    require(fallback is None or mechanisms is None or "uprobe-multi" not in mechanisms,
            f"a fallback session attached uprobe-multi: {backend!r} {mechanisms!r}")
    scope_filter = backend["scope_filter"]
    require(scope_filter in SCOPE_FILTERS, f"invalid scope filter: {backend!r}")
    require(scope_filter != "kernel-pid+bpf" or fallback is None,
            f"a kernel pid filter with a fallback: {backend!r}")
    if not terminal:
        pid_scope = document["capture"]["scope"] == "pid"
        require(exact_equal(scope_filter is not None, pid_scope),
                f"scope filter disagrees with the capture scope: {backend!r}")


def exact_object_capture(status):
    """P0-only ship vehicle: the closed build-scope disclosure. A stubbed
    (v0.4.0) build disclaims attribute coverage with the finite
    `not_enabled` reason; FULL builds report available with no reason."""
    exact_keys(status, OBJECT_CAPTURE_KEYS, "object_capture")
    require(isinstance(status["available"], bool),
            f"invalid object capture availability: {status!r}")
    require(status["reason"] in OBJECT_CAPTURE_REASONS,
            f"invalid object capture reason: {status!r}")
    require(exact_equal(status["available"], status["reason"] is None),
            f"object capture availability disagrees with its reason: {status!r}")


def exact_profile_v3_selection(document, *, terminal=False, run=False):
    """Validate the closed, bounded profile-v3 selection/privacy extension."""
    require_typed_entry(document)
    if not terminal:
        require(document["schema"] == PROFILE_SCHEMA, document["schema"])
        require(document["lane"] == PROFILE_LANE, document.get("lane"))
        # The terminal trace carries no `capture` header, so only live
        # profile documents state their selecting scope here.
        exact_capture_scope(document)
        evidence = document["evidence"]
    else:
        evidence = document
    exact_evidence_keys(evidence, profile=True, terminal=terminal, child=run)
    require(not metrics_scope_rows(evidence), "the metrics scope row never files on the profile lane")
    if not terminal:
        exact_counter_function_timing(document)
    exact_scheduling_evidence(evidence)
    exact_kernel_control(evidence)
    exact_task_uprobe_link_losses(evidence)
    exact_ring_accounting(evidence["ring_accounting"])
    exact_terminal_verdict(evidence)
    missing = PROFILE_V3_FIELDS - set(evidence)
    require(not missing, f"missing profile-v3 evidence: {sorted(missing)}")
    for field in (
        "learned_staged_files", "learned_event_loss", "learned_cap_skipped",
        "learned_proof_gaps",
    ):
        uint(evidence[field], U64_MAX, field)
    selection = evidence["interface_selection"]
    exact_keys(selection, SELECTION_KEYS, "interface_selection")
    require(isinstance(selection["selection_truncated"], bool), selection)
    modules = evidence["discovery"]

    def module_ref(value, label):
        uint(value, U32_MAX, label)
        require(value < len(modules), f"{label} refers to missing module: {value}")

    providers = selection["providers"]
    require(isinstance(providers, list) and len(providers) <= min(len(modules), 512), providers)
    for provider in providers:
        exact_keys(provider, {"module", "coverage"}, "selection provider")
        module_ref(provider["module"], "selection provider module")
        require(provider["coverage"] in SELECTION_COVERAGE, provider)
    require(providers == sorted(providers, key=lambda item: item["module"]), "unsorted providers")
    require(len({item["module"] for item in providers}) == len(providers), "duplicate providers")

    exports = selection["standard_exports"]
    require(isinstance(exports, list) and len(exports) <= min(len(modules), 512), exports)
    for export in exports:
        exact_keys(export, {"module", "status"}, "standard export")
        module_ref(export["module"], "standard export module")
        require(export["status"] in STANDARD_EXPORT_STATUS, export)
    require(exports == sorted(exports, key=lambda item: item["module"]), "unsorted exports")
    require(len({item["module"] for item in exports}) == len(exports), "duplicate exports")

    surfaces = selection["inventory_surfaces"]
    require(isinstance(surfaces, list) and len(surfaces) <= 512, surfaces)
    expected_ordinal = Counter()
    for surface in surfaces:
        exact_keys(surface, {"module", "ordinal", "kind"}, "inventory surface")
        module_ref(surface["module"], "inventory surface module")
        uint(surface["ordinal"], U16_MAX, "inventory surface ordinal")
        require(exact_equal(surface["ordinal"], expected_ordinal[surface["module"]]), surface)
        expected_ordinal[surface["module"]] += 1
        require(surface["kind"] in {"legacy", "interface"}, surface)
    require(
        surfaces == sorted(surfaces, key=lambda item: (item["module"], item["ordinal"])),
        "unsorted inventory surfaces",
    )

    tuples = selection["tuples"]
    require(isinstance(tuples, list) and len(tuples) <= 16, tuples)
    for tuple_ in tuples:
        exact_keys(
            tuple_,
            {"module", "request", "rv", "result", "table_match",
             "inventory_matches", "authority", "count"},
            "selection tuple",
        )
        module_ref(tuple_["module"], "selection tuple module")
        exact_selection_request(tuple_["request"], "selection request")
        uint(tuple_["rv"], U64_MAX, "selection rv")
        uint(tuple_["count"], U64_MAX, "selection count", positive=True)
        require(isinstance(tuple_["table_match"], bool), tuple_)
        require(tuple_["authority"] in SELECTION_AUTHORITIES, tuple_)
        matches = tuple_["inventory_matches"]
        require(isinstance(matches, list) and len(matches) <= 16, matches)
        previous = -1
        for match in matches:
            exact_keys(match, {"surface", "name_agrees", "version_agrees"}, "selection match")
            uint(match["surface"], U16_MAX, "selection match surface")
            require(match["surface"] < len(surfaces), f"missing selection surface: {match}")
            require(exact_equal(surfaces[match["surface"]]["module"], tuple_["module"]), match)
            require(match["surface"] > previous, "duplicate or unsorted selection matches")
            previous = match["surface"]
            require(isinstance(match["name_agrees"], bool), match)
            require(isinstance(match["version_agrees"], bool), match)
        require(exact_equal(tuple_["table_match"], bool(matches)), tuple_)
        result = tuple_["result"]
        if result is not None:
            exact_selection_result(result, "selection result")
        if tuple_["rv"] != 0 or result is None:
            require(not matches and not tuple_["table_match"] and tuple_["authority"] == "none", tuple_)
            require(exact_equal(tuple_["rv"], 0) or result is None, tuple_)
        elif matches:
            readable = (
                result["name"] not in {"null", "unreadable"}
                and result["version"] not in {"null", "unreadable"}
            )
            require(
                tuple_["authority"] == ("inventory" if readable else "none"),
                tuple_,
            )
        elif tuple_["authority"] == "selection_count_only":
            # Target pins and observed ordinals authorize counts independently
            # of names, version labels and returned flag bits. A null table
            # cannot supply such an observation; an unreadable header can.
            require(result["version"] != "null", tuple_)
        else:
            require(tuple_["authority"] == "none", tuple_)
        for match in matches:
            surface = surfaces[match["surface"]]
            if surface["kind"] == "legacy" or result is None or result["name"] in {"null", "unreadable"}:
                require(not match["name_agrees"], f"invalid name agreement: {match}")
            if result is None or result["version"] in {"null", "unreadable"}:
                require(not match["version_agrees"], f"invalid version agreement: {match}")
    serialized_tuples = [selection_tuple_key(item) for item in tuples]
    require(serialized_tuples == sorted(serialized_tuples), "unsorted selection tuples")
    require(len(set(serialized_tuples)) == len(tuples), "duplicate selection tuples")

    mechanisms = evidence["attach_mechanisms"]
    require(
        isinstance(mechanisms, list) and mechanisms == sorted(set(mechanisms))
        and set(mechanisms) <= ATTACH_MECHANISMS,
        f"invalid attach mechanisms: {mechanisms!r}",
    )
    require(
        (not mechanisms) == (exact_equal(evidence["attached_probes"], 0)),
        f"attach mechanisms disagree with attached probes: {mechanisms!r}",
    )
    exact_attach_backend(evidence["attach_backend"], mechanisms, document, terminal=terminal)
    exact_object_capture(evidence["object_capture"])
    for field in ("pid_descendant_gaps", "multi_rebuild_gaps"):
        uint(evidence[field], U64_MAX, field)
    for field in (
        "pid_descendant_gaps_admitted",
        "member_stop_attached", "member_stop_unattached",
    ):
        uint(evidence[field], U64_MAX, field)
    require(
        evidence["pid_descendant_gaps_admitted"] <= evidence["pid_descendant_gaps"],
        f"admitted gaps above the gap total: {evidence['pid_descendant_gaps_admitted']} "
        f"> {evidence['pid_descendant_gaps']}",
    )
    loss = (
        selection["selection_truncated"]
        or any(item["coverage"] not in {"observed", "absent_covered"} for item in providers)
        or any(item["status"] not in {"present", "legacy_absent", "required_absent"} for item in exports)
        or any(item["authority"] == "selection_count_only" for item in tuples)
        or any(exact_equal(item["rv"], 0) and item["authority"] == "none" for item in tuples)
        or evidence["pid_descendant_gaps"] != 0
        or evidence["multi_rebuild_gaps"] != 0
    )
    if loss:
        require(evidence["completeness"] == "PARTIAL", "selection loss cannot be COMPLETE")


def exact_role_counts(description):
    exact_keys(description, {"observer_calls", "inspect_calls", "helper_calls"}, "role description")
    require(exact_equal(description, {
        "observer_calls": 0, "inspect_calls": 0, "helper_calls": 10,
    }), f"observer/helper roles are reversed or widened: {description}")


def helper_selection_call_count():
    """The helper's exact `C_GetInterface` call count, derived from the
    fixed selector×flag matrix in its source (SYSPLAN residual F-50/F5.7:
    the ten-call promise used to be a self-test against a literal, wired
    to no artifact — now the matrix bounds are read from the artifact and
    the count must still be exactly ten)."""
    text = splitsources.read("crates/discover/src/discover.rs")
    selectors = re.search(r"for selector in 0\.\.(\d+)u8", text)
    flags = re.search(r"for flag in \[0u8, 1\]", text)
    require(selectors is not None, "helper selector loop is not the fixed 0..N matrix")
    require(flags is not None, "helper flag loop is not the fixed [0, 1] matrix")
    require(
        text.count("get_interface(name_ptr, version_ptr, &mut output, flags)") == 1,
        "helper must make its interface call at exactly one site",
    )
    return int(selectors.group(1)) * 2


# The enforced per-capture semantic-state key budget
# (`semantics::MAX_STATE_KEYS`). Pinning its value here forces the oracle
# and the producer to change together.
SEMANTIC_KEY_BUDGET = 262144


def exact_evidence_keys(evidence, *, profile, terminal=False, child=False, historical=False):
    counter_keys = set(HISTORICAL_COUNTERS if historical else COUNTERS)
    wanted = (BASE_EVIDENCE_KEYS - set(COUNTERS)) | counter_keys
    if historical:
        # Retained v2-metrics documents predate scheduling evidence, like
        # the newer counters HISTORICAL_COUNTERS already excludes, and
        # predate the residual terminal/override/handoff/env evidence too.
        # They also predate active_slots (U-14, 2026-09-23). The set is
        # HISTORICAL_DROPPED_EVIDENCE_KEYS, shared with the boundary's
        # historical form (same constants, never a parallel list).
        wanted -= HISTORICAL_DROPPED_EVIDENCE_KEYS
    wanted |= PROFILE_V3_FIELDS if profile else METRICS_V3_FIELDS
    if historical:
        # Retained v0.7.1 metrics documents predate the shared gap
        # and learned counts (v0.7.2 metrics disclosure).
        wanted -= METRICS_V3_FIELDS
    if terminal:
        wanted |= TRACE_TERMINAL_KEYS
    # The trace terminal's counted caller-reasons fold: past the
    # 4096-caller cap the record carries `caller_reasons_overflow`;
    # under the cap the field is absent, so it is allowed only when
    # present — never pre-added — and only on terminal documents.
    if terminal and "caller_reasons_overflow" in evidence:
        wanted.add("caller_reasons_overflow")
        exact_caller_reasons_overflow(evidence["caller_reasons_overflow"])
    if not historical and not terminal and "counter_collection" in evidence:
        wanted.add("counter_collection")
        exact_counter_collection(evidence["counter_collection"])
    if not historical and not terminal and "selected_detail" in evidence:
        wanted.add("selected_detail")
        exact_selected_detail(evidence["selected_detail"])
    # The operator-miss lists ride the terminal trace EVIDENCE lane like
    # the profile lane (`trace --module <miss>` publishes them there):
    # additive in every current lane that renders them, like
    # `slot_sizing` below. `unmatched_excludes` keeps its existing
    # terminal exclusion (outside this ruling's scope).
    if not historical and "excluded_modules" in evidence:
        wanted.add("excluded_modules")
        exact_excluded_modules(evidence["excluded_modules"])
    if not historical and not terminal and "unmatched_excludes" in evidence:
        wanted.add("unmatched_excludes")
        exact_unmatched_excludes(evidence["unmatched_excludes"])
    if not historical and "unmatched_forwarding" in evidence:
        wanted.add("unmatched_forwarding")
        exact_unmatched_forwarding(evidence["unmatched_forwarding"])
    if not historical and "unmatched_modules" in evidence:
        wanted.add("unmatched_modules")
        exact_unmatched_modules(evidence["unmatched_modules"])
    if not historical and not terminal and "legacy_collection" in evidence:
        wanted.add("legacy_collection")
        exact_legacy_collection(evidence["legacy_collection"])
    # Host-sized Detailed ceiling disclosure (schema v3 `slot_sizing`):
    # additive in every current lane that renders it — profile, metrics,
    # owned-run and terminal trace evidence all flow through here —
    # while retained v2-metrics documents predate it.
    if not historical and "slot_sizing" in evidence:
        wanted.add("slot_sizing")
        exact_slot_sizing(evidence["slot_sizing"])
    # View-collapse fix1: the initial deep-scan selection counted gap
    # (schema v3 `deep_scan_selection`): additive in every current lane
    # that renders it — profile, metrics, owned-run and terminal trace
    # evidence all flow through here — while retained v2-metrics
    # documents predate it.
    if not historical and "deep_scan_selection" in evidence:
        wanted.add("deep_scan_selection")
        exact_deep_scan_selection(evidence["deep_scan_selection"])
    # Zero-byte snapshot: the complete per-class retry breakdown (schema
    # v3 `discovery_retry_classes`): additive in every current lane that
    # renders it — profile, metrics, owned-run and terminal trace
    # evidence all flow through here — while retained v2-metrics
    # documents predate it.
    if not historical and "discovery_retry_classes" in evidence:
        wanted.add("discovery_retry_classes")
        exact_discovery_retry_classes(evidence["discovery_retry_classes"])
    # Transient pin-omission settlement fix1: settled omissions publish
    # as proof notes (schema v3 `pin_omission_notes`): additive in every
    # current lane that renders them, while retained v2-metrics
    # documents predate them.
    if not historical and "pin_omission_notes" in evidence:
        wanted.add("pin_omission_notes")
        exact_pin_omission_notes(evidence["pin_omission_notes"])
    # The instant up to which the counts go: absent when it is unknown.
    if not historical and "counted_until_ns" in evidence:
        wanted.add("counted_until_ns")
        uint(evidence["counted_until_ns"], U64_MAX, "counted_until_ns")
    # Slots that kept their hooks past their time: absent when there is none.
    if not historical and "kept_hooks" in evidence:
        wanted.add("kept_hooks")
        kept = evidence["kept_hooks"]
        require(
            isinstance(kept, list) and kept and all(isinstance(text, str) and text for text in kept),
            f"kept_hooks must be a nonempty list of texts: {kept!r}",
        )
    # Module-only discovery disclosure (schema v3 `discovery_mode`):
    # present only on --module-only captures, which scan nothing.
    if not historical and "discovery_mode" in evidence:
        wanted.add("discovery_mode")
        exact_discovery_mode(evidence["discovery_mode"])
    # The refused-pause annotation, additive in every lane that renders
    # it (owned runs only in practice; the key stays absent elsewhere).
    if not historical and "pause_refused" in evidence:
        wanted.add("pause_refused")
        require(
            evidence["pause_refused"] in PAUSE_REFUSALS,
            f"invalid pause_refused: {evidence['pause_refused']!r}",
        )
    # The zero-snapshot terminal report: the failed read's finite name,
    # with the observation cause and an empty function table. A degraded
    # snapshot never established a mode or generation, so the
    # `counter_collection` object cannot accompany it; the legacy gap
    # object can and does (every cell unknown).
    if not historical and "snapshot_failure" in evidence:
        wanted.add("snapshot_failure")
        require(
            evidence["snapshot_failure"] in SNAPSHOT_FAILURES,
            f"invalid snapshot_failure: {evidence['snapshot_failure']!r}",
        )
        require(
            "counter_collection" not in evidence,
            "a snapshot failure has no accepted read to describe",
        )
    # 7.10b short-lived splits: additive in every lane that renders
    # them, including the terminal trace EVIDENCE object (which flows
    # through `versioned_evidence` like the profile lane).
    # Rows without a provider file that counted anything, beside the
    # number of all such rows, only when the two differ.
    if not historical and "module_unresolved_counted_slots" in evidence:
        wanted.add("module_unresolved_counted_slots")
        counted = evidence["module_unresolved_counted_slots"]
        require(u64(counted) and counted < evidence["module_unresolved_slots"],
                f"invalid module_unresolved_counted_slots: {counted!r}")
    if not historical and "gap_exe_hints" in evidence:
        wanted.add("gap_exe_hints")
        exact_static_hint_split(evidence["gap_exe_hints"], "gap_exe_hints")
    if not historical and "target_exec_hints" in evidence:
        wanted.add("target_exec_hints")
        exact_static_hint_split(evidence["target_exec_hints"], "target_exec_hints")
    # Processes that exited during their memory re-scan: additive in
    # every current lane, all four keys together, only when one is owed.
    if not historical and EXIT_RESCAN_KEYS & set(evidence):
        wanted |= EXIT_RESCAN_KEYS
        exact_exit_rescans(evidence)
    else:
        require(not exit_rescan_rows(evidence), "an exit-rescan skip row needs its exit_rescan_* counts")
    if not historical and "gap_exit_mappings" in evidence:
        # 7.10b: instance hooks never attach under aggregate policy,
        # so the exit-mapping split never arms in metrics documents.
        require(profile, "gap_exit_mappings is profile-only")
        wanted.add("gap_exit_mappings")
        exact_exit_mappings_split(evidence["gap_exit_mappings"])
    # 7.10b: the engine arms exactly one consumer per capture, so the
    # gap splits and the target split never publish together.
    require(
        "target_exec_hints" not in evidence
        or ("gap_exe_hints" not in evidence
            and "gap_exit_mappings" not in evidence),
        "gap and target splits never publish together",
    )
    actual = set(evidence)
    if child:
        wanted.add("child_still_running")
        # Run-tree (v0.7.0): the handed-back survivor count, present on
        # every run document (measured zero when the tree retired
        # cleanly). Annotation only: the paired `run process tree` skip
        # carries the verdict.
        wanted.add("run_tree_handed_back")
    require(exact_equal(actual, wanted), f"unexpected evidence keys: missing={sorted(wanted - actual)}, extra={sorted(actual - wanted)}")
    if not historical:
        # Historical v2-metrics documents predate active_slots (see above);
        # every current document's bound lives in one shared helper.
        exact_active_slots_bound(evidence)
        require(exact_equal(evidence["semantic_key_budget"], SEMANTIC_KEY_BUDGET),
                f"semantic_key_budget drifted: {evidence['semantic_key_budget']!r}")
        require(u64(evidence["unregistered_standard_layout_mechanisms"]),
                f"invalid unregistered_standard_layout_mechanisms: "
                f"{evidence['unregistered_standard_layout_mechanisms']!r}")
    if child:
        require(isinstance(evidence["child_still_running"], bool),
                f"invalid child_still_running: {evidence['child_still_running']!r}")
        require(u64(evidence["run_tree_handed_back"]),
                f"invalid run_tree_handed_back: {evidence['run_tree_handed_back']!r}")


def exact_caller_reasons_overflow(value):
    """The trace terminal's counted caller-reasons fold: the rendered
    failing lines folded past the caller cap (`folded_lines`) and the
    distinct folded (function, rv) pairs (`folded_rows`). The producer
    publishes it only once a line folded, so both counts are positive."""
    exact_keys(value, {"folded_lines", "folded_rows"}, "caller_reasons_overflow")
    require(u64(value["folded_lines"], positive=True),
            f"invalid caller_reasons_overflow.folded_lines: {value!r}")
    require(u64(value["folded_rows"], positive=True),
            f"invalid caller_reasons_overflow.folded_rows: {value!r}")


def exact_excluded_modules(value):
    """The additive --exclude-module hit list: one closed row per distinct
    excluded file (fstat identity plus the in-scope process count)."""
    require(isinstance(value, list), f"excluded_modules must be an array: {value!r}")
    for row in value:
        exact_keys(row, EXCLUDED_MODULE_KEYS, "excluded_modules row")
        require(isinstance(row["path"], str) and row["path"],
                f"invalid excluded_modules.path: {row!r}")
        require(u64(row["dev"]), f"invalid excluded_modules.dev: {row!r}")
        require(u64(row["ino"]), f"invalid excluded_modules.ino: {row!r}")
        require(u64(row["processes"], positive=True),
                f"invalid excluded_modules.processes: {row!r}")


def exact_unmatched_excludes(value):
    """The additive --exclude-module miss list: operator inputs that matched
    no mapped file, in operator order."""
    require(isinstance(value, list) and all(isinstance(item, str) for item in value),
            f"unmatched_excludes must be a string array: {value!r}")


def exact_unmatched_forwarding(value):
    """The additive --forwarding-module miss list: operator inputs that
    matched no mapped file, in operator order."""
    require(isinstance(value, list) and all(isinstance(item, str) for item in value),
            f"unmatched_forwarding must be a string array: {value!r}")


def exact_unmatched_modules(value):
    """The additive --module miss list: operator inputs that matched
    no mapped file, in operator order."""
    require(isinstance(value, list) and all(isinstance(item, str) for item in value),
            f"unmatched_modules must be a string array: {value!r}")


def slot_stats_cost_bytes(slots, possible_cpus):
    """Mirror of `stats_cost_bytes` (src/capacity.rs) at release geometry:
    STATS (slots times 296 bytes times CPUs) plus the fixed RV hash (keys
    plus per-CPU values). Python integers cannot overflow; the producer's
    u64 saturation is unreachable at real host geometries."""
    return (
        slots * SLOT_STATS_BYTES * possible_cpus
        + SLOT_SIZING_RV_ENTRIES * SLOT_SIZING_RV_KEY_BYTES
        + SLOT_SIZING_RV_ENTRIES * SLOT_SIZING_RV_VALUE_BYTES * possible_cpus
    )


def ring_unexplained(evidence, ring):
    """One ring's measured unexplained remainder, or 0 when the ring has
    no account or the remainder is unmeasured. Mirrors
    `render::ring_unexplained`: unknown is unknown, never a gap."""
    accounting = evidence.get("ring_accounting") or {}
    account = accounting.get(ring) or {}
    unexplained = account.get("unexplained")
    return unexplained if isinstance(unexplained, int) and unexplained > 0 else 0


def exact_ring_accounting(accounting):
    """Closed per-ring cross-check shape plus the producer's counter
    relationship (`unexplained = produced - consumed - still_queued`
    whenever the remainder is measured): a remainder that does not match
    its own inputs is a misattribution, not evidence."""
    require(
        isinstance(accounting, dict) and set(accounting) <= RING_ACCOUNTING_RINGS,
        f"ring_accounting key set: {accounting!r}",
    )
    for ring in sorted(accounting):
        account = accounting[ring]
        label = f"ring_accounting.{ring}"
        require(
            isinstance(account, dict)
            and RING_ACCOUNT_REQUIRED <= set(account)
            and set(account) <= RING_ACCOUNT_REQUIRED | RING_ACCOUNT_OPTIONAL,
            f"{label} key set: {account!r}",
        )
        for key in RING_ACCOUNT_REQUIRED | RING_ACCOUNT_OPTIONAL:
            if key in account:
                uint(account[key], U64_MAX, f"{label}.{key}")
        if "still_queued" in account or "unexplained" in account:
            require(
                "still_queued" in account and "unexplained" in account,
                f"{label} carries a half remainder: {account!r}",
            )
            require(
                exact_equal(
                    account["unexplained"],
                    max(0, account["produced"] - account["consumed"] - account["still_queued"]),
                ),
                f"{label} unexplained disagrees with its inputs: {account!r}",
            )


def exact_discovery_mode(mode):
    """The module-only disclosure (schema v3 `discovery_mode`): the
    single const value the producer stamps on --module-only evidence.
    Informational only: it never feeds verdicts."""
    if mode != "module-only":
        raise AssertionError(
            f"discovery_mode must be 'module-only', got {mode!r}")


def exact_slot_sizing(sizing):
    """The additive host-sized-ceiling disclosure (schema v3 `slot_sizing`):
    closed six-field shape plus the producer's scalar/budget relationships
    (`size_detailed_slots`, src/capacity.rs). Present only when the budget
    trimmed the compiled ceiling, so the effective count sits strictly
    below the compiled one and never below the 512 floor — the floor binds
    even when its estimated cost exceeds the budget. Informational only:
    it never feeds verdicts and never forces PARTIAL."""
    exact_keys(sizing, SLOT_SIZING_KEYS, "slot_sizing")
    requested = sizing["requested_slots"]
    effective = sizing["effective_slots"]
    cpus = sizing["possible_cpus"]
    mem = sizing["mem_total_bytes"]
    budget = sizing["budget_bytes"]
    stats = sizing["stats_bytes"]
    uint(requested, U32_MAX, "slot_sizing.requested_slots")
    uint(effective, U32_MAX, "slot_sizing.effective_slots")
    uint(cpus, U64_MAX, "slot_sizing.possible_cpus", positive=True)
    uint(mem, U64_MAX, "slot_sizing.mem_total_bytes")
    uint(budget, U64_MAX, "slot_sizing.budget_bytes")
    uint(stats, U64_MAX, "slot_sizing.stats_bytes")
    require(
        exact_equal(requested, MAX_SLOTS),
        f"slot_sizing requested is not the compiled ceiling: {sizing!r}",
    )
    require(
        MIN_SIZED_SLOTS <= effective < requested,
        f"slot_sizing effective is not a trimmed ceiling: {sizing!r}",
    )
    require(
        exact_equal(budget, max(STATS_BUDGET_FLOOR_BYTES, mem // 100)),
        f"slot_sizing budget is not max(64 MiB, 1% of MemTotal): {sizing!r}",
    )
    require(
        exact_equal(stats, slot_stats_cost_bytes(effective, cpus)),
        f"slot_sizing stats cost is not the effective-count cost: {sizing!r}",
    )
    # Exact fit: the next slot up never fits the budget. The fitted cost
    # fits too — except at the 512 floor, which binds even when its
    # estimated cost exceeds the budget.
    require(
        slot_stats_cost_bytes(effective + 1, cpus) > budget,
        f"slot_sizing effective is not the largest fitting count: {sizing!r}",
    )
    require(
        stats <= budget or exact_equal(effective, MIN_SIZED_SLOTS),
        f"slot_sizing over-budget cost above the floor: {sizing!r}",
    )


def exact_deep_scan_selection(selection):
    """The additive deep-scan selection counted gap (schema v3
    `deep_scan_selection`): closed four-count shape plus the producer's
    over-cap relationship. Present only over the cap, so the user
    process count sits strictly above the configured cap; the
    deep-scanned and shape-covered counts partition the examined and
    shared subsets below it. Counts only, never identities; it never
    feeds verdicts by itself — the paired finite skip carries the
    `skipped` cause."""
    exact_keys(selection, DEEP_SCAN_SELECTION_KEYS, "deep_scan_selection")
    processes = selection["processes"]
    deep_scanned = selection["deep_scanned"]
    shape_covered = selection["shape_covered"]
    scan_cap = selection["scan_cap"]
    for key in DEEP_SCAN_SELECTION_KEYS:
        require(u64(selection[key]), f"invalid deep_scan_selection.{key}: {selection!r}")
    require(
        processes > scan_cap,
        f"an under-cap deep_scan_selection object must be omitted: {selection!r}",
    )
    require(
        deep_scanned <= scan_cap,
        f"deep_scan_selection deep_scanned exceeds its cap: {selection!r}",
    )
    require(
        deep_scanned + shape_covered <= processes,
        f"deep_scan_selection counts exceed its processes: {selection!r}",
    )


def exit_rescan_rows(evidence):
    """The skip rows carrying the exit-rescan reason."""
    return [
        row for row in evidence.get("skipped") or []
        if isinstance(row, dict) and row.get("reason") == EXIT_RESCAN_REASON
    ]


def exact_exit_rescans(evidence):
    """The exit-rescan disclosure: proven-exited processes whose failed
    memory re-scan owes a record, their captured calls (null when one
    count is unknown) and a bounded pid-ordered list of
    {pid, start_time, executable, calls, unscanned_mapping} retained at
    admission (never comm or a command line), with the overflow count.
    The paired finite skip row is present exactly when the keys are."""
    for key in EXIT_RESCAN_KEYS:
        require(key in evidence, f"exit_rescan_* keys travel together: missing {key}")
    processes = evidence["exit_rescan_processes"]
    calls = evidence["exit_rescan_calls"]
    entries = evidence["exit_rescan_list"]
    dropped = evidence["exit_rescan_list_dropped"]
    require(u64(processes, positive=True), f"invalid exit_rescan_processes: {processes!r}")
    require(calls is None or u64(calls), f"invalid exit_rescan_calls: {calls!r}")
    require(u64(dropped), f"invalid exit_rescan_list_dropped: {dropped!r}")
    require(
        isinstance(entries, list) and len(entries) <= EXIT_RESCAN_LIST_LIMIT,
        f"invalid exit_rescan_list: {entries!r}",
    )
    require(
        exact_equal(len(entries) + dropped, processes),
        f"exit_rescan_list plus dropped must equal processes: {len(entries)}+{dropped} != {processes}",
    )
    require(
        exact_equal(dropped, 0) or len(entries) == EXIT_RESCAN_LIST_LIMIT,
        "exit_rescan_list drops only past its limit",
    )
    pids = []
    for entry in entries:
        keys = set(entry) if isinstance(entry, dict) else set()
        optional = keys - EXIT_RESCAN_ENTRY_KEYS
        require(
            EXIT_RESCAN_ENTRY_KEYS <= keys and optional <= {"executable_unknown"},
            f"exit_rescan_list entry key set: {entry!r}",
        )
        uint(entry["pid"], 0xFFFF_FFFF, "exit_rescan_list pid", positive=True)
        require(
            entry["start_time"] is None or u64(entry["start_time"]),
            f"invalid exit_rescan_list start_time: {entry!r}",
        )
        if entry["executable"] is None:
            require(
                entry.get("executable_unknown") in EXIT_RESCAN_EXECUTABLE_UNKNOWN,
                f"an unknown exit_rescan executable names its reason: {entry!r}",
            )
        else:
            require(
                isinstance(entry["executable"], str) and entry["executable"].startswith("/")
                and "executable_unknown" not in entry,
                f"invalid exit_rescan_list executable: {entry!r}",
            )
        require(
            entry["calls"] is None or u64(entry["calls"]),
            f"invalid exit_rescan_list calls: {entry!r}",
        )
        require(
            isinstance(entry["unscanned_mapping"], bool),
            f"invalid exit_rescan_list unscanned_mapping: {entry!r}",
        )
        pids.append(entry["pid"])
    require(pids == sorted(pids), f"exit_rescan_list is pid-ordered: {pids!r}")
    listed = [entry["calls"] for entry in entries]
    if calls is not None:
        require(
            all(count is not None for count in listed),
            "a known exit_rescan_calls total has known entries",
        )
        require(
            sum(listed) <= calls and (dropped > 0 or exact_equal(sum(listed), calls)),
            f"exit_rescan_list calls disagree with the total: {listed!r} vs {calls}",
        )
    else:
        require(
            dropped > 0 or any(count is None for count in listed),
            "an unknown exit_rescan_calls total names an unknown entry",
        )
    rows = exit_rescan_rows(evidence)
    require(
        rows == [{"name": "discovery subject", "reason": EXIT_RESCAN_REASON}],
        f"exit_rescan_* counts need exactly one discovery-subject skip row: {rows!r}",
    )


def exact_discovery_retry_classes(breakdown):
    """The additive retry breakdown (schema v3 `discovery_retry_classes`):
    a nonempty object mapping each nonzero noise label to its positive
    u64 count. Present only when discovery retried, so a present-but-empty
    object — like a null, a non-object, an unknown label, or a
    non-positive or uncountable value — fails closed. Counts only; it
    never feeds verdicts by itself — the paired `skipped` rows carry the
    cause."""
    require(
        isinstance(breakdown, dict) and bool(breakdown),
        f"discovery_retry_classes must be a nonempty object: {breakdown!r}",
    )
    require(
        set(breakdown) <= DISCOVERY_RETRY_CLASSES,
        f"discovery_retry_classes labels: {breakdown!r}",
    )
    for label in sorted(breakdown):
        require(
            u64(breakdown[label], positive=True),
            f"invalid discovery_retry_classes.{label}: {breakdown!r}",
        )


def exact_pin_omission_notes(notes):
    """The additive settled-omission notes (schema v3 `pin_omission_notes`):
    a nonempty list of closed-shape proof notes. Each note names the healed
    object (path, dev, ino, digest), the omission window (omitted and
    rejoined stamps plus their exact duration, settled no earlier), and
    the per-module loss counts at both ends — equal pairs, the proof that
    nothing moved. Present only when an omission settled, so a
    present-but-empty list fails closed. Notes only; they never feed
    verdicts."""
    require(
        isinstance(notes, list) and bool(notes),
        f"pin_omission_notes must be a nonempty list: {notes!r}",
    )
    for note in notes:
        exact_keys(note, PIN_OMISSION_NOTE_KEYS, "pin_omission_notes[]")
        require(
            note["kind"] == "transient_pin_omission",
            f"invalid pin_omission_notes[].kind: {note!r}",
        )
        require(
            isinstance(note["path"], str) and bool(note["path"]),
            f"invalid pin_omission_notes[].path: {note!r}",
        )
        dev = note["dev"]
        require(
            isinstance(dev, list) and len(dev) == 2 and all(u64(part) for part in dev),
            f"invalid pin_omission_notes[].dev: {note!r}",
        )
        uint(note["ino"], U64_MAX, "pin_omission_notes[].ino")
        require(digest_ok(note), f"invalid pin_omission_notes[].sha256: {note!r}")
        uint(note["omitted_ns"], U64_MAX, "pin_omission_notes[].omitted_ns")
        uint(note["rejoined_ns"], U64_MAX, "pin_omission_notes[].rejoined_ns")
        uint(note["settled_ns"], U64_MAX, "pin_omission_notes[].settled_ns")
        uint(note["duration_ns"], U64_MAX, "pin_omission_notes[].duration_ns")
        require(
            note["omitted_ns"] <= note["rejoined_ns"] <= note["settled_ns"],
            f"pin_omission_notes[] window runs backward: {note!r}",
        )
        require(
            exact_equal(note["duration_ns"], note["rejoined_ns"] - note["omitted_ns"]),
            f"pin_omission_notes[].duration_ns is not the window: {note!r}",
        )
        for stem in ("module_entries_skipped", "module_history_skips"):
            uint(note[f"{stem}_at_omission"], U64_MAX, f"pin_omission_notes[].{stem}_at_omission")
            uint(note[f"{stem}_at_settle"], U64_MAX, f"pin_omission_notes[].{stem}_at_settle")
            require(
                exact_equal(note[f"{stem}_at_omission"], note[f"{stem}_at_settle"]),
                f"pin_omission_notes[].{stem} moved during the window: {note!r}",
            )
        for stem in ("module_refused", "module_lowered"):
            require(
                type(note[f"{stem}_at_omission"]) is bool,
                f"invalid pin_omission_notes[].{stem}_at_omission: {note!r}",
            )
            require(
                type(note[f"{stem}_at_settle"]) is bool,
                f"invalid pin_omission_notes[].{stem}_at_settle: {note!r}",
            )
            require(
                exact_equal(note[f"{stem}_at_omission"], note[f"{stem}_at_settle"]),
                f"pin_omission_notes[].{stem} moved during the window: {note!r}",
            )


def exact_counter_bank_gaps(gaps):
    """The additive per-bank gap object: counts and finite flags only,
    present only when the acquisition was partial."""
    exact_keys(gaps, BANK_GAPS_KEYS, "counter bank_gaps")
    require(u64(gaps["failed_slots"]),
            f"invalid counter bank_gaps.failed_slots: {gaps!r}")
    for flag in ("health_failed", "kernel_failed"):
        require(type(gaps[flag]) is bool,
                f"invalid counter bank_gaps.{flag}: {gaps!r}")
    require(gaps["failed_slots"] > 0 or gaps["health_failed"] or gaps["kernel_failed"],
            f"a clean counter bank_gaps object must be omitted: {gaps!r}")


def exact_legacy_collection(legacy):
    """The additive legacy gap object: counts and finite cell names only,
    present only when the legacy read was partial."""
    exact_keys(legacy, LEGACY_COLLECTION_KEYS, "legacy_collection")
    require(u64(legacy["unread_stats"]),
            f"invalid legacy_collection.unread_stats: {legacy!r}")
    require(u64(legacy["unread_internal"]),
            f"invalid legacy_collection.unread_internal: {legacy!r}")
    require(type(legacy["rv_failed"]) is bool,
            f"invalid legacy_collection.rv_failed: {legacy!r}")
    names = legacy["unknown_evidence"]
    require(isinstance(names, list) and all(isinstance(name, str) for name in names)
            and len(names) == len(set(names)) and set(names) <= set(LEGACY_UNKNOWN_CELLS),
            f"invalid legacy_collection.unknown_evidence: {legacy!r}")
    require(names == [name for name in LEGACY_UNKNOWN_CELLS if name in set(names)],
            f"legacy_collection.unknown_evidence must be in bit order: {legacy!r}")
    require(legacy["unread_stats"] > 0 or legacy["unread_internal"] > 0
            or legacy["rv_failed"] or names,
            f"a clean legacy_collection gap object must be omitted: {legacy!r}")


def exact_static_hint_split(split, name):
    """The additive 7.10b static-hint split (`gap_exe_hints` /
    `target_exec_hints`): the pinned label and scope plus four
    saturating-u64 counts. A zero split is valid (an armed capture
    with an empty subpopulation); only the shape is pinned."""
    exact_keys(split, STATIC_HINT_SPLIT_KEYS, name)
    require(split["label"] == STATIC_HINT_LABEL,
            f"invalid {name}.label: {split!r}")
    require(split["scope"] == STATIC_HINT_SCOPE,
            f"invalid {name}.scope: {split!r}")
    for count in STATIC_HINT_COUNTS:
        require(u64(split[count]), f"invalid {name}.{count}: {split!r}")


def exact_exit_mappings_split(split):
    """The additive 7.10b exit-mapping split (`gap_exit_mappings`): a
    kernel observation, so no label or scope rides it — exactly the
    two saturating-u64 counts."""
    exact_keys(split, EXIT_MAPPINGS_SPLIT_KEYS, "gap_exit_mappings")
    require(u64(split["mapped"]), f"invalid gap_exit_mappings.mapped: {split!r}")
    require(u64(split["unknown"]), f"invalid gap_exit_mappings.unknown: {split!r}")


def exact_counter_collection(collection):
    """Derived availability of the accepted cumulative snapshot, not intent."""
    require(isinstance(collection, dict)
            and COUNTER_COLLECTION_KEYS <= set(collection) <= COUNTER_COLLECTION_KEYS | {"bank_gaps", "rv_lower_bound"},
            f"counter_collection key set: {collection!r}")
    require(collection["mode"] in ("counts", "timestamps", "latency"),
            f"invalid counter mode: {collection!r}")
    require(u64(collection["generation"]) and collection["generation"] > 0,
            f"invalid counter generation: {collection!r}")
    window = collection["read_window"]
    if window is not None:
        exact_keys(window, {"started_ns", "finished_ns"}, "counter read_window")
        require(u64(window["started_ns"]) and u64(window["finished_ns"])
                and window["started_ns"] <= window["finished_ns"],
                f"invalid counter read_window: {window!r}")
    require(type(collection["discontinuity"]) is bool,
            f"invalid counter discontinuity: {collection!r}")
    require(collection["status"] in ("fresh", "stale"),
            f"invalid counter status: {collection!r}")
    failure = collection["failure"]
    require(failure is None or isinstance(failure, str) and failure in COUNTER_COLLECTION_FAILURES,
            f"invalid counter failure: {collection!r}")
    health = collection["health"]
    if health is not None:
        exact_keys(health, {"saturated", "contended"}, "counter health")
        require(all(type(value) is bool for value in health.values()),
                f"invalid counter health: {health!r}")
    gaps = collection.get("bank_gaps")
    if gaps is not None:
        exact_counter_bank_gaps(gaps)
    if "rv_lower_bound" in collection:
        require(collection["rv_lower_bound"] is True,
                f"a clean counter rv_lower_bound flag must be omitted: {collection!r}")
    if collection["status"] == "fresh":
        if gaps is None:
            require(failure is None and exact_equal(health, {"saturated": False, "contended": False}),
                    f"fresh counter collection must have accepted healthy rows: {collection!r}")
        elif gaps["health_failed"]:
            require(failure is None and health is None,
                    f"fresh counter collection with a health gap must report unknown health: {collection!r}")
        else:
            require(failure is None and exact_equal(health, {"saturated": False, "contended": False}),
                    f"fresh counter collection with gaps must have accepted healthy rows: {collection!r}")
    else:
        require(failure is not None and health is None,
                f"stale counter collection must retain a failure and unknown attempt health: {collection!r}")


def exact_selected_detail(section):
    """The additive 6.15 selection envelope: closed keys, finite refusal
    and event vocabularies, no process identity. The selection record
    names the requested endpoint plus its resolved slot (or the named
    refusal); the window ledger rows, lineage and brackets follow."""
    require(isinstance(section, dict), "selected_detail must be an object")
    require(set(section) <= SELECTED_DETAIL_KEYS,
            f"unexpected selected_detail keys: {sorted(set(section) - SELECTED_DETAIL_KEYS)}")
    require(SELECTED_DETAIL_REQUIRED <= set(section),
            f"missing selected_detail keys: {sorted(SELECTED_DETAIL_REQUIRED - set(section))}")
    if "selection" in section:
        exact_selected_detail_selection(section["selection"])
    events = section["events"]
    require(isinstance(events, list), "selected_detail events must be an array")
    for row in events:
        exact_selected_detail_event(row)
    if "lineage" in section:
        exact_selected_detail_lineage(section["lineage"])
    if "aggregate" in section:
        exact_selected_detail_bracket(section["aggregate"], detail=False)
    if "detail" in section:
        exact_selected_detail_bracket(section["detail"], detail=True)


def exact_selected_detail_selection(selection):
    require(isinstance(selection, dict), "selected_detail selection must be an object")
    require(set(selection) <= SELECTED_DETAIL_SELECTION_KEYS,
            f"unexpected selected_detail selection keys: "
            f"{sorted(set(selection) - SELECTED_DETAIL_SELECTION_KEYS)}")
    require(SELECTED_DETAIL_SELECTION_REQUIRED <= set(selection),
            "selected_detail selection must name its endpoint")
    require(isinstance(selection["endpoint"], str) and selection["endpoint"],
            f"invalid selected endpoint: {selection!r}")
    require(("slot" in selection) == ("file_offset" in selection),
            f"selected slot and file_offset arrive together: {selection!r}")
    if "slot" in selection:
        uint(selection["slot"], U32_MAX, "selected_detail selection.slot")
    if "file_offset" in selection:
        require(u64(selection["file_offset"]),
                f"invalid selected_detail selection.file_offset: {selection!r}")
    if "names" in selection:
        names = selection["names"]
        require(isinstance(names, list) and names
                and all(isinstance(name, str) and name for name in names),
                f"invalid selected_detail selection.names: {selection!r}")
    if "refusal" in selection:
        require(selection["refusal"] in SELECTED_DETAIL_SELECTION_REFUSALS,
                f"invalid selected_detail selection.refusal: {selection!r}")


def exact_selected_detail_ids(row, label):
    """The stable numeric ids every ledger row carries: the u64 request
    serial plus the u32 caller/provider registry ids (never PIDs)."""
    require(u64(row["request"]), f"invalid {label}.request: {row!r}")
    uint(row["caller"], U32_MAX, f"{label}.caller")
    uint(row["provider"], U32_MAX, f"{label}.provider")


def exact_selected_detail_event(row):
    require(isinstance(row, dict) and isinstance(row.get("event"), str),
            f"selected_detail event must name itself: {row!r}")
    event = row["event"]
    if event in SELECTED_DETAIL_WINDOW_EVENTS:
        allowed = set(SELECTED_DETAIL_WINDOW_ROW_KEYS) | {"note"}
        require(set(row) <= allowed,
                f"unexpected selected_detail {event} keys: {sorted(set(row) - allowed)}")
        require(set(SELECTED_DETAIL_WINDOW_ROW_KEYS) <= set(row),
                f"missing selected_detail {event} keys: {row!r}")
        exact_selected_detail_ids(row, f"selected_detail {event}")
        require(u64(row["seq"]), f"invalid selected_detail {event}.seq: {row!r}")
        if "note" in row:
            require(isinstance(row["note"], str),
                    f"invalid selected_detail {event}.note: {row!r}")
    elif event == "close_refused":
        exact_keys(row, SELECTED_DETAIL_CLOSE_REFUSED_KEYS, "selected_detail close_refused")
        exact_selected_detail_ids(row, "selected_detail close_refused")
        require(u64(row["view"]), f"invalid selected_detail close_refused.view: {row!r}")
        require(u64(row["endpoint_offset"]),
                f"invalid selected_detail close_refused.endpoint_offset: {row!r}")
        require(row["refusal"] in SELECTED_DETAIL_GATE_WORDS,
                f"invalid selected_detail close_refused.refusal: {row!r}")
    elif event == "reserve_refused":
        exact_keys(row, SELECTED_DETAIL_RESERVE_REFUSED_KEYS, "selected_detail reserve_refused")
        exact_selected_detail_ids(row, "selected_detail reserve_refused")
        require(row["refusal"] in SELECTED_DETAIL_ADAPTER_WORDS,
                f"invalid selected_detail reserve_refused.refusal: {row!r}")
        require(row["seq"] is None or u64(row["seq"]),
                f"invalid selected_detail reserve_refused.seq: {row!r}")
    elif event == "start_refused":
        exact_keys(row, SELECTED_DETAIL_START_REFUSED_KEYS, "selected_detail start_refused")
        exact_selected_detail_ids(row, "selected_detail start_refused")
        require(row["reason"] in SELECTED_DETAIL_REFUSAL_LABELS,
                f"invalid selected_detail start_refused.reason: {row!r}")
    elif event == "promotion_outcome":
        require(row.get("outcome") in SELECTED_DETAIL_OUTCOMES,
                f"invalid selected_detail promotion_outcome.outcome: {row!r}")
        outcome = row["outcome"]
        if outcome == "active":
            exact_keys(row, {"event", "request", "outcome", "caller", "provider"},
                       "selected_detail promotion_outcome")
            require(u64(row["request"]),
                    f"invalid selected_detail promotion_outcome.request: {row!r}")
            uint(row["caller"], U32_MAX, "selected_detail promotion_outcome.caller")
            uint(row["provider"], U32_MAX, "selected_detail promotion_outcome.provider")
        else:
            exact_keys(row, {"event", "request", "outcome", "reason"},
                       "selected_detail promotion_outcome")
            require(u64(row["request"]),
                    f"invalid selected_detail promotion_outcome.request: {row!r}")
            vocabulary = (SELECTED_DETAIL_REFUSAL_LABELS if outcome == "refused"
                          else SELECTED_DETAIL_END_LABELS)
            require(row["reason"] in vocabulary,
                    f"invalid selected_detail promotion_outcome.reason: {row!r}")
    else:
        raise AssertionError(f"unknown selected_detail event: {event!r}")


def exact_selected_detail_mark(mark, label):
    exact_keys(mark, SELECTED_DETAIL_MARK_KEYS, label)
    require(u64(mark["seq"]), f"invalid {label}.seq: {mark!r}")
    require(u64(mark["generation"], positive=True),
            f"invalid {label}.generation: {mark!r}")
    require(isinstance(mark["indices"], list)
            and all(isinstance(index, int) and not isinstance(index, bool)
                    and 0 <= index <= U32_MAX for index in mark["indices"]),
            f"invalid {label}.indices: {mark!r}")
    require(isinstance(mark["bank_ids"], list)
            and all(isinstance(pair, list) and len(pair) == 2
                    and all(isinstance(bank, int) and not isinstance(bank, bool)
                            and 0 <= bank <= U32_MAX for bank in pair)
                    for pair in mark["bank_ids"]),
            f"invalid {label}.bank_ids: {mark!r}")
    require(mark["transaction"] is None or u64(mark["transaction"], positive=True),
            f"invalid {label}.transaction: {mark!r}")


def exact_selected_detail_drift(drift):
    require(isinstance(drift, dict) and drift.get("kind") in SELECTED_DETAIL_DRIFT_KINDS,
            f"invalid selected_detail lineage.drift: {drift!r}")
    kind = drift["kind"]
    if kind == "generation":
        exact_keys(drift, {"kind", "before", "after"}, "selected_detail drift")
        require(u64(drift["before"], positive=True) and u64(drift["after"], positive=True),
                f"invalid selected_detail drift: {drift!r}")
    elif kind == "indices":
        exact_keys(drift, {"kind", "before", "after"}, "selected_detail drift")
        for side in ("before", "after"):
            require(isinstance(drift[side], list)
                    and all(isinstance(index, int) and not isinstance(index, bool)
                            and 0 <= index <= U32_MAX for index in drift[side]),
                    f"invalid selected_detail drift.{side}: {drift!r}")
    elif kind == "bank_ids":
        exact_keys(drift, {"kind", "bank", "before", "after"}, "selected_detail drift")
        uint(drift["bank"], U32_MAX, "selected_detail drift.bank")
        for side in ("before", "after"):
            require(drift[side] is None
                    or (isinstance(drift[side], int) and not isinstance(drift[side], bool)
                        and 0 <= drift[side] <= U32_MAX),
                    f"invalid selected_detail drift.{side}: {drift!r}")
    else:
        exact_keys(drift, {"kind", "before", "after"}, "selected_detail drift")
        for side in ("before", "after"):
            require(drift[side] is None or u64(drift[side], positive=True),
                    f"invalid selected_detail drift.{side}: {drift!r}")


def exact_selected_detail_lineage(lineage):
    exact_keys(lineage, SELECTED_DETAIL_LINEAGE_KEYS, "selected_detail lineage")
    require(u64(lineage["request"]), f"invalid selected_detail lineage.request: {lineage!r}")
    uint(lineage["caller"], U32_MAX, "selected_detail lineage.caller")
    uint(lineage["provider"], U32_MAX, "selected_detail lineage.provider")
    require(u64(lineage["view"]), f"invalid selected_detail lineage.view: {lineage!r}")
    require(u64(lineage["endpoint_offset"]),
            f"invalid selected_detail lineage.endpoint_offset: {lineage!r}")
    uint(lineage["broad_original_index"], U32_MAX, "selected_detail lineage.broad_original_index")
    require(u64(lineage["broad_generation"], positive=True),
            f"invalid selected_detail lineage.broad_generation: {lineage!r}")
    require(u64(lineage["detail_generation"]),
            f"invalid selected_detail lineage.detail_generation: {lineage!r}")
    require(u64(lineage["broad_read_seq_before"]),
            f"invalid selected_detail lineage.broad_read_seq_before: {lineage!r}")
    require(u64(lineage["broad_read_seq_after"]),
            f"invalid selected_detail lineage.broad_read_seq_after: {lineage!r}")
    exact_selected_detail_mark(lineage["broad_mark_before"], "selected_detail lineage.mark_before")
    exact_selected_detail_mark(lineage["broad_mark_after"], "selected_detail lineage.mark_after")
    require(lineage["drift"] is None or isinstance(lineage["drift"], dict),
            f"invalid selected_detail lineage.drift: {lineage!r}")
    if lineage["drift"] is not None:
        exact_selected_detail_drift(lineage["drift"])
    require(lineage["after_read"] in SELECTED_DETAIL_AFTER_READS,
            f"invalid selected_detail lineage.after_read: {lineage!r}")


def exact_selected_detail_rv_counts(counts, label):
    """Return-value rows keyed by the canonical decimal u64 the
    collector renders (serde integer-map keys, no leading zeros);
    possibly empty, never negative."""
    require(isinstance(counts, dict), f"invalid {label}: {counts!r}")
    for key, value in counts.items():
        require(isinstance(key, str) and len(key) <= 20
                and re.fullmatch(r"0|[1-9][0-9]*", key) is not None
                and int(key) <= U64_MAX and u64(value),
                f"invalid {label}[{key!r}]: {value!r}")


def exact_selected_detail_row(row, mode, label):
    wanted = set(SELECTED_DETAIL_ROW_BASE_KEYS)
    if mode in ("timestamps", "latency"):
        wanted |= {"total_ns", "max_ns"}
    if mode == "latency":
        wanted.add("buckets")
    exact_keys(row, wanted, label)
    uint(row["slot"], U32_MAX, f"{label}.slot")
    uint(row["object"], U32_MAX, f"{label}.object")
    require(u64(row["file_offset"]), f"invalid {label}.file_offset: {row!r}")
    for field in ("entered", "returned", "errors"):
        require(u64(row[field]), f"invalid {label}.{field}: {row!r}")
    exact_selected_detail_rv_counts(row["rv_counts"], f"{label}.rv_counts")
    if mode in ("timestamps", "latency"):
        require(u64(row["total_ns"]), f"invalid {label}.total_ns: {row!r}")
        require(u64(row["max_ns"]), f"invalid {label}.max_ns: {row!r}")
    if mode == "latency":
        require(isinstance(row["buckets"], list)
                and len(row["buckets"]) == SELECTED_DETAIL_LATENCY_BUCKETS
                and all(u64(bucket) for bucket in row["buckets"]),
                f"invalid {label}.buckets: {row!r}")


def exact_selected_detail_bracket(fragment, *, detail):
    """One close bracket: scope-wide aggregate rows or the selected
    child's own detail rows. Same cells, separate units, never summed."""
    keys = SELECTED_DETAIL_DETAIL_KEYS if detail else SELECTED_DETAIL_AGGREGATE_KEYS
    exact_keys(fragment, keys, "selected_detail detail" if detail else "selected_detail aggregate")
    label = "selected_detail detail" if detail else "selected_detail aggregate"
    require(fragment["scope"] == ("detail" if detail else "broad"),
            f"invalid {label}.scope: {fragment!r}")
    require(fragment["unit"] == "calls", f"invalid {label}.unit: {fragment!r}")
    require(fragment["mode"] in SELECTED_DETAIL_MODES,
            f"invalid {label}.mode: {fragment!r}")
    if detail:
        require(u64(fragment["detail_generation"]),
                f"invalid {label}.detail_generation: {fragment!r}")
    else:
        require(u64(fragment["seq_before"]), f"invalid {label}.seq_before: {fragment!r}")
        require(u64(fragment["seq_after"]), f"invalid {label}.seq_after: {fragment!r}")
    require(type(fragment["mode_mixed"]) is bool,
            f"invalid {label}.mode_mixed: {fragment!r}")
    require(isinstance(fragment["rows"], list), f"invalid {label}.rows: {fragment!r}")
    for row in fragment["rows"]:
        exact_selected_detail_row(row, fragment["mode"], f"{label}.row")


def exact_counter_function_timing(document):
    """Counter mode describes the accepted rows' existing timing capability."""
    if document["evidence"].get("snapshot_failure") is not None:
        require(
            document["functions"] == [],
            "a snapshot failure leaves no aggregate rows",
        )
    collection = document["evidence"].get("counter_collection")
    if collection is None:
        return
    mode = collection["mode"]
    require(isinstance(document["functions"], list), "counter functions must be an array")
    for row in document["functions"]:
        require(isinstance(row, dict) and "latency_ns" in row,
                "counter function must state timing availability")
        timing = row["latency_ns"]
        if mode == "counts":
            require(timing is None, "counts function cannot publish measured timing")
            continue
        exact_keys(timing, {"approximate", "p50", "p95", "p99", "total", "max"},
                   "counter function timing")
        require(timing["approximate"] is (mode == "latency"),
                "counter mode disagrees with function percentile availability")
        require(u64(timing["total"]) and u64(timing["max"]),
                "counter timing totals must be measured u64 values")
        calls = row.get("calls")
        require(u64(calls), f"counter function call count is not u64: {row!r}")
        if mode == "latency" and calls:
            percentiles = [timing[field] for field in ("p50", "p95", "p99")]
            require(all(u64(value) for value in percentiles),
                    "a called latency function must publish its percentiles")
            require(percentiles == sorted(percentiles) and percentiles[-1] <= timing["max"],
                    "counter function percentiles are unordered or exceed max")
        else:
            for field in ("p50", "p95", "p99"):
                require(timing[field] is None,
                        "counter function percentile disagrees with measurement capability")


def selection_tuple_key(tuple_):
    """Producer field order, rebuilt independently of input object key order."""
    request = tuple_["request"]
    result = tuple_["result"]
    canonical = {
        "module": tuple_["module"],
        "request": {"name": request["name"], "version": request["version"], "flags": request["flags"]},
        "rv": tuple_["rv"],
        "result": None if result is None else {
            "name": result["name"], "version": result["version"], "flags": result["flags"],
        },
        "table_match": tuple_["table_match"],
        "inventory_matches": [
            {"surface": item["surface"], "name_agrees": item["name_agrees"],
             "version_agrees": item["version_agrees"]}
            for item in tuple_["inventory_matches"]
        ],
        "authority": tuple_["authority"],
        "count": tuple_["count"],
    }
    return json.dumps(canonical, separators=(",", ":"))


def selection_matrix_rows(document):
    """Return every data row in the allowlist's selector matrix."""
    lines = document.splitlines()
    header = "| query order | selector | flags | request name | request version |"
    start = lines.index(header)
    require(
        lines[start + 1] == "| ---: | ---: | ---: | --- | --- |",
        "allowlist-v2 selector matrix header is malformed",
    )
    rows = []
    for line in lines[start + 2:]:
        if not line.startswith("|"):
            break
        rows.append(line)
    return rows


def exact_capture_scope(document):
    """`capture.scope` names which scope selected the capture, nothing more.

    Exactly `pid`, `cgroup`, or `system` (observed-profile-v3 § capture):
    the kind, never a PID number or cgroup path. The message stays finite
    and non-echoing so an invalid value is rejected, never repeated.
    """
    capture = document.get("capture")
    require(isinstance(capture, dict), "capture must be an object")
    scope = capture.get("scope")
    require(
        isinstance(scope, str) and scope in ("pid", "cgroup", "system"),
        "capture.scope must be exactly pid, cgroup, or system",
    )


def exact_metrics_schema(document, *, run=False):
    require_typed_entry(document)
    require(document["schema"] == METRICS_SCHEMA, document["schema"])
    require(document["lane"] == METRICS_LANE, document.get("lane"))
    require(document["capture"]["mode"] == "metrics", document["capture"])
    require(document["capture"]["privacy_mode"] == "aggregate-only", document["capture"])
    exact_capture_scope(document)
    exact_evidence_keys(document["evidence"], profile=False, child=run)
    exact_counter_function_timing(document)
    # Metrics exposes the actual Session backend/filter without publishing
    # profile-only successful-link mechanisms or selection verdict authority.
    exact_attach_backend(document["evidence"]["attach_backend"], None, document)
    exact_object_capture(document["evidence"]["object_capture"])
    exact_scheduling_evidence(document["evidence"])
    exact_kernel_control(document["evidence"])
    exact_task_uprobe_link_losses(document["evidence"])
    exact_ring_accounting(document["evidence"]["ring_accounting"])
    exact_metrics_gap_counts(document["evidence"], run=run)
    exact_terminal_verdict(document["evidence"])


def metrics_scope_rows(evidence):
    """Skipped rows filed under the metrics short-lived scope subject."""
    return [skip for skip in evidence.get("skipped", [])
            if isinstance(skip, dict) and skip.get("name") == METRICS_SKIP_SUBJECT]


def exact_metrics_gap_counts(evidence, *, run=False):
    """v0.7.2 metrics disclosure: the shared gap, member-stop, rebuild
    and learned counts are u64 in metrics documents too, the admitted
    split never exceeds its total, and a descendant gap cannot be
    COMPLETE. Rebuild gaps stay selection-gated: they never force
    PARTIAL here the way they do on the profile lane. Non-owned
    metrics stages, loses and caps nothing (no owned proofs and no
    fanotify drain exist there), so all three learned counts read
    zero; owned runs learn from their own tree through
    policy-independent staging and may carry nonzero counts. The
    scope row files exactly when a non-owned metrics capture holds
    gaps past admitted: mid-run admissions scanned their mappers,
    so an all-admitted capture reads PARTIAL through the gap cause
    with no row. Owned runs learn from their own tree and never
    owe it.
    """
    for field in ("pid_descendant_gaps", "multi_rebuild_gaps",
                  "pid_descendant_gaps_admitted",
                  "member_stop_attached", "member_stop_unattached",
                  "learned_staged_files", "learned_event_loss",
                  "learned_cap_skipped", "learned_proof_gaps"):
        uint(evidence[field], U64_MAX, field)
    require(
        evidence["pid_descendant_gaps_admitted"] <= evidence["pid_descendant_gaps"],
        f"admitted gaps above the gap total: {evidence['pid_descendant_gaps_admitted']} "
        f"> {evidence['pid_descendant_gaps']}",
    )
    if not run:
        for field in ("learned_staged_files", "learned_event_loss",
                      "learned_cap_skipped", "learned_proof_gaps"):
            require(exact_equal(evidence[field], 0),
                    f"non-owned metrics learned count is nonzero: {field}")
    if evidence["pid_descendant_gaps"] != 0:
        require(evidence["completeness"] == "PARTIAL", "descendant gaps cannot be COMPLETE")
    rows = metrics_scope_rows(evidence)
    require(all(row == {"name": METRICS_SKIP_SUBJECT, "reason": METRICS_SHORT_LIVED_REASON} for row in rows), f"metrics scope row is not the finite row: {rows!r}")
    if run:
        require(not rows, "owned runs learn from their own tree: no metrics scope row")
    elif evidence["pid_descendant_gaps"] > evidence["pid_descendant_gaps_admitted"]:
        require(
            len(rows) == 1,
            "a metrics capture that lost short-lived processes owes its scope row",
        )
    else:
        require(not rows, "a metrics capture with no unadmitted gap owes no scope row")


def exact_historical_metrics_schema(document, *, run=False):
    """Validate a retained v2-metrics document without accepting v3 fields."""
    require_typed_entry(document)
    require(document["schema"] == HISTORICAL_METRICS_SCHEMA, document["schema"])
    require(document["capture"]["mode"] == "metrics", document["capture"])
    require(document["capture"]["privacy_mode"] == "aggregate-only", document["capture"])
    exact_evidence_keys(
        document["evidence"], profile=False, child=run, historical=True
    )


def exact_scheduling_evidence(evidence):
    """Closed scheduling shape plus the loss-split identities.

    The splits are checked against the published loss counters, not just
    for shape: a capture/detach attribution that does not sum to the
    counter it claims to decompose is a misattribution, not evidence.
    """
    scheduling = evidence.get("scheduling")
    require(isinstance(scheduling, dict), "scheduling evidence must be an object")
    actual = set(scheduling)
    require(
        actual == SCHEDULING_KEYS,
        f"unexpected scheduling keys: missing={sorted(SCHEDULING_KEYS - actual)}, "
        f"extra={sorted(actual - SCHEDULING_KEYS)}",
    )
    for name in SCHEDULING_U64_KEYS:
        require(u64(scheduling[name]), f"scheduling.{name}: invalid counter {scheduling[name]!r}")
    require(
        exact_equal(scheduling["terminal_drain_bound"], SCHEDULING_TERMINAL_DRAIN_BOUND),
        f"scheduling.terminal_drain_bound: want {SCHEDULING_TERMINAL_DRAIN_BOUND}, "
        f"got {scheduling['terminal_drain_bound']}",
    )
    require(
        scheduling["terminal_drain_truncated"] is False
        or scheduling["terminal_drain_truncated"] is True,
        f"scheduling.terminal_drain_truncated: invalid bool "
        f"{scheduling['terminal_drain_truncated']!r}",
    )
    require(
        scheduling["sink_policy"] == SCHEDULING_SINK_POLICY,
        f"scheduling.sink_policy: want {SCHEDULING_SINK_POLICY!r}, "
        f"got {scheduling['sink_policy']!r}",
    )
    phases = scheduling["phase_ms"]
    require(isinstance(phases, dict), "scheduling.phase_ms must be an object")
    require(
        set(phases) == set(SCHEDULING_PHASE_KEYS),
        f"unexpected phase_ms keys: {sorted(phases)}",
    )
    for name in SCHEDULING_PHASE_KEYS:
        require(u64(phases[name]), f"scheduling.phase_ms.{name}: invalid counter {phases[name]!r}")
    stamps = scheduling["phase_mono_ns"]
    require(isinstance(stamps, dict), "scheduling.phase_mono_ns must be an object")
    require(
        set(stamps) == set(SCHEDULING_PHASE_TS_KEYS),
        f"unexpected phase_mono_ns keys: {sorted(stamps)}",
    )
    for name in SCHEDULING_PHASE_TS_KEYS[:3]:
        value = stamps[name]
        require(
            value is None or u64(value),
            f"scheduling.phase_mono_ns.{name}: invalid stamp {value!r}",
        )
    require(
        stamps["loop_end_reason"] in SCHEDULING_LOOP_END_REASONS,
        f"scheduling.phase_mono_ns.loop_end_reason: invalid reason "
        f"{stamps['loop_end_reason']!r}",
    )
    # Identities: present stamps are nondecreasing (attach, then loop
    # start, then loop end), and the reason agrees with whether the loop
    # ended — an ended loop never reports "unstarted" and vice versa.
    present = [stamps[name] for name in SCHEDULING_PHASE_TS_KEYS[:3]
               if stamps[name] is not None]
    require(
        present == sorted(present),
        f"scheduling.phase_mono_ns: stamps out of order "
        f"{[stamps[name] for name in SCHEDULING_PHASE_TS_KEYS[:3]]!r}",
    )
    require(
        (stamps["loop_end_mono_ns"] is None)
        == (stamps["loop_end_reason"] == "unstarted"),
        f"scheduling.phase_mono_ns: loop_end {stamps['loop_end_mono_ns']!r} "
        f"disagrees with reason {stamps['loop_end_reason']!r}",
    )
    exact_scheduling_stage_timing(scheduling)
    exact_scheduling_gap_distribution(scheduling)
    exact_scheduling_newcomer_queue(scheduling)
    exact_scheduling_resource(scheduling)
    event_split = scheduling["capture_event_loss"] + scheduling["detach_event_loss"]
    require(
        exact_equal(event_split, evidence["event_loss"]),
        f"scheduling event split {event_split} != event_loss {evidence['event_loss']}",
    )
    discovery_split = (
        scheduling["capture_discovery_loss"] + scheduling["detach_discovery_loss"]
    )
    require(
        exact_equal(discovery_split, evidence["discovery_ring_loss"]),
        f"scheduling discovery split {discovery_split} != discovery_ring_loss "
        f"{evidence['discovery_ring_loss']}",
    )


def exact_scheduling_stage_timing(scheduling):
    """Closed per-stage timing shape (Phase 2).

    Stage totals are leaf-span sums on a different clock from `phase_ms`,
    so no identity is asserted between them — only shape, and the
    longest-op coherence: all three fields null together (no span was
    recorded) or all three present together.
    """
    for name in ("stage_ms", "stage_invocations"):
        stages = scheduling[name]
        require(isinstance(stages, dict), f"scheduling.{name} must be an object")
        require(
            set(stages) == set(SCHEDULING_STAGE_KEYS),
            f"unexpected {name} keys: {sorted(stages)}",
        )
        for key in SCHEDULING_STAGE_KEYS:
            require(
                u64(stages[key]),
                f"scheduling.{name}.{key}: invalid counter {stages[key]!r}",
            )
    longest = scheduling["longest_op"]
    require(isinstance(longest, dict), "scheduling.longest_op must be an object")
    require(
        set(longest) == set(SCHEDULING_LONGEST_OP_KEYS),
        f"unexpected longest_op keys: {sorted(longest)}",
    )
    require(
        longest["stage"] is None or longest["stage"] in SCHEDULING_STAGE_KEYS,
        f"scheduling.longest_op.stage: invalid stage {longest['stage']!r}",
    )
    require(
        longest["op"] is None
        or (isinstance(longest["op"], str) and longest["op"] != ""),
        f"scheduling.longest_op.op: invalid op {longest['op']!r}",
    )
    require(
        longest["duration_ms"] is None or u64(longest["duration_ms"]),
        f"scheduling.longest_op.duration_ms: invalid duration "
        f"{longest['duration_ms']!r}",
    )
    nulls = sum(1 for key in SCHEDULING_LONGEST_OP_KEYS if longest[key] is None)
    require(
        nulls in (0, 3),
        f"scheduling.longest_op: null and present fields mix {longest!r}",
    )
    if nulls == 0:
        require(
            scheduling["stage_invocations"][longest["stage"]] > 0,
            f"scheduling.longest_op: stage {longest['stage']!r} claims a span "
            f"but has no invocations",
        )


def exact_scheduling_gap_distribution(scheduling):
    """Closed gap-distribution shape plus the max identity.

    Quantiles are bucket upper bounds (estimates); the maximum is exact
    and must agree with `max_inter_drain_gap_ms` whenever a gap was
    sampled. With no samples every quantile is null — a missing sample,
    never a zero.
    """
    gaps = scheduling["inter_drain_gap"]
    require(isinstance(gaps, dict), "scheduling.inter_drain_gap must be an object")
    require(
        set(gaps) == set(SCHEDULING_GAP_KEYS),
        f"unexpected inter_drain_gap keys: {sorted(gaps)}",
    )
    require(u64(gaps["samples"]), f"scheduling.inter_drain_gap.samples: invalid "
            f"counter {gaps['samples']!r}")
    for key in SCHEDULING_GAP_KEYS[1:]:
        require(
            gaps[key] is None or u64(gaps[key]),
            f"scheduling.inter_drain_gap.{key}: invalid quantile {gaps[key]!r}",
        )
    if gaps["samples"] == 0:
        require(
            all(gaps[key] is None for key in SCHEDULING_GAP_KEYS[1:]),
            f"scheduling.inter_drain_gap: no samples but quantiles present {gaps!r}",
        )
    else:
        require(
            exact_equal(gaps["max_ms"], scheduling["max_inter_drain_gap_ms"]),
            f"scheduling.inter_drain_gap.max_ms {gaps['max_ms']} != "
            f"max_inter_drain_gap_ms {scheduling['max_inter_drain_gap_ms']}",
        )
        if gaps["p50_ms"] is not None and gaps["p99_ms"] is not None:
            require(
                gaps["p50_ms"] <= gaps["p99_ms"],
                f"scheduling.inter_drain_gap: p50 {gaps['p50_ms']} > "
                f"p99 {gaps['p99_ms']}",
            )


def exact_scheduling_newcomer_queue(scheduling):
    """Closed newcomer-queue shape (Phase 2). Ages are whole milliseconds
    from first-seen to admission or drop; clock-unknown samples count in
    the `*_unknown` counters and never enter a mean or maximum."""
    queue = scheduling["newcomer_queue"]
    require(isinstance(queue, dict), "scheduling.newcomer_queue must be an object")
    require(
        set(queue)
        == set(SCHEDULING_NEWCOMER_U64_KEYS) | set(SCHEDULING_NEWCOMER_NULLABLE_KEYS),
        f"unexpected newcomer_queue keys: {sorted(queue)}",
    )
    for key in SCHEDULING_NEWCOMER_U64_KEYS:
        require(
            u64(queue[key]),
            f"scheduling.newcomer_queue.{key}: invalid counter {queue[key]!r}",
        )
    for key in SCHEDULING_NEWCOMER_NULLABLE_KEYS:
        require(
            queue[key] is None or u64(queue[key]),
            f"scheduling.newcomer_queue.{key}: invalid age {queue[key]!r}",
        )


def exact_scheduling_resource(scheduling):
    """Closed resource-timeline shape (Phase 2): `/proc/self` samples at
    capture start, attach readiness, and loop end, plus the bounded
    periodic summary. Every sample field is null when its read or parse
    failed — missing, never zero."""
    resource = scheduling["resource"]
    require(isinstance(resource, dict), "scheduling.resource must be an object")
    require(
        set(resource) == set(SCHEDULING_RESOURCE_KEYS),
        f"unexpected resource keys: {sorted(resource)}",
    )
    require(u64(resource["samples"]), f"scheduling.resource.samples: invalid "
            f"counter {resource['samples']!r}")
    require(
        resource["max_rss_kb"] is None or u64(resource["max_rss_kb"]),
        f"scheduling.resource.max_rss_kb: invalid rss {resource['max_rss_kb']!r}",
    )
    for name in SCHEDULING_RESOURCE_KEYS[2:]:
        sample = resource[name]
        require(
            isinstance(sample, dict),
            f"scheduling.resource.{name} must be an object",
        )
        require(
            set(sample) == set(SCHEDULING_RESOURCE_SAMPLE_KEYS),
            f"unexpected resource.{name} keys: {sorted(sample)}",
        )
        for key in SCHEDULING_RESOURCE_SAMPLE_KEYS:
            require(
                sample[key] is None or u64(sample[key]),
                f"scheduling.resource.{name}.{key}: invalid sample {sample[key]!r}",
            )


def exact_task_uprobe_link_losses(evidence):
    """The live v3 schemas make task-uprobe loss a typed completeness gate."""
    value = evidence["task_uprobe_link_losses"]
    require(u64(value), f"invalid task_uprobe_link_losses: {value!r}")
    if value != 0:
        require(
            evidence["completeness"] != "COMPLETE",
            "task-uprobe link loss cannot be COMPLETE",
        )


def loader_discovery_complete(loader):
    """render.rs `LoaderDiscovery::complete`: only neutral strategies,
    qualified pre-constructor or pause-protected timing, and eligible or
    pause-protected initial sets; dlopen timing is a gap only while a hit
    is unaccounted. Fully benign hits do not gate exactness even with
    unproven timing; a missing `benign_hits` defaults to zero so old
    reports verify under the old rule."""
    def timing_gaps(timing):
        return timing["known_pre_relocation"] + timing["unproven"] + timing["none"]

    benign_hits = loader.get("benign_hits", 0)
    return (
        exact_equal(loader["strategies"]["dlopen_return"], 0)
        and exact_equal(loader["strategies"]["unavailable"], 0)
        and (exact_equal(benign_hits, loader["hits"]) or exact_equal(timing_gaps(loader["dlopen_timing"]), 0))
        and exact_equal(timing_gaps(loader["initial_set_timing"]), 0)
        and exact_equal(loader["initial_set_capture"]["none"], 0)
        and exact_equal(loader["state_read_failures"], 0)
    )


def selection_observation_complete(selection):
    """render.rs `InterfaceSelection::observation_complete`."""
    return (
        not selection["selection_truncated"]
        and all(p["coverage"] in ("observed", "absent_covered") for p in selection["providers"])
        and all(e["status"] in ("present", "legacy_absent", "required_absent") for e in selection["standard_exports"])
        and all(
            not (
                exact_equal(t["rv"], 0)
                and t["result"] is not None
                and not t["inventory_matches"]
                and t["authority"] == "none"
            )
            for t in selection["tuples"]
        )
    )


def expected_gap_classes(evidence):
    """Recompute the producer's gap classes from the published counters.

    Mirrors `render::Evidence::gap_classes` gate for gate and in order, so a
    document whose classes or `verdict_detail` disagree with its own counters
    is refused. A lane carrying `interface_selection` (profile, terminal
    trace) is selection-aware; metrics is blind to selection state by
    construction but gates on descendant gaps like every other lane
    (v0.7.2 metrics disclosure).
    """
    profile = "interface_selection" in evidence
    scheduling = evidence["scheduling"]
    stdout_data_sink = evidence["gap_classes"]["stdout_data_sink"]
    require(isinstance(stdout_data_sink, bool), f"invalid stdout_data_sink: {stdout_data_sink!r}")
    gates = {
        "observation": [
            ("discovery", not evidence["discovery"]),
            ("slots", exact_equal(evidence["slots"], 0)),
            ("scan_unavailable", evidence["scan_unavailable"] is not None),
            ("modules_skipped", bool(evidence["modules_skipped"])),
            ("attach_failures", bool(evidence["attach_failures"])),
            ("kept_hooks", bool(evidence.get("kept_hooks"))),
            ("skipped", any(s["reason"] != NULL_POINTER_REASON for s in evidence["skipped"])),
            ("in_flight_at_end", evidence["in_flight_at_end"] > 0),
            (
                "surfaces",
                any(s["walk"] != "full" or s["acquisition"] != "ok" for s in evidence["surfaces"]),
            ),
            ("vendor_interfaces", evidence["vendor_interfaces"] > 0),
            ("interface_list", evidence["interface_list"].startswith("error:")),
            ("event_loss", evidence["event_loss"] > 0),
            ("coverage_retired_slots", evidence["coverage_retired_slots"] > 0),
            ("start_insert_failures", evidence["start_insert_failures"] > 0),
            ("unmatched_returns", evidence["unmatched_returns"] > 0),
            ("rv_update_failures", evidence["rv_update_failures"] > 0),
            ("cgroup_scope_failures", evidence["cgroup_scope_failures"] > 0),
            ("abi_refusals", evidence["abi_refusals"] > 0),
            ("malformed_records", evidence["malformed_records"] > 0),
            ("provider_changed", evidence["provider_changed"] is True),
            ("kernel_control", kernel_control_lossy(evidence)),
            ("pid_namespace", evidence["pid_namespace"]["observer"] != "initial"),
            ("proc_namespace_mismatch", evidence["pid_namespace"].get("proc_pids") != "observer"),
            ("unprotected_live_windows", evidence["unprotected_live_windows"] > 0),
            ("discovery_ring_loss", evidence["discovery_ring_loss"] > 0),
            ("discovery_ring_unexplained", ring_unexplained(evidence, "discovery") > 0),
            ("events_ring_unexplained", ring_unexplained(evidence, "events") > 0),
            ("discovery_state_failures", evidence["discovery_state_failures"] > 0),
            ("discovery_read_failures", evidence["discovery_read_failures"] > 0),
            ("discovery_truncated", evidence["discovery_truncated"] > 0),
            ("task_uprobe_link_losses", evidence["task_uprobe_link_losses"] > 0),
            ("pause_partial", evidence["pause_partial"] > 0),
            ("pause_unavailable", evidence["pause_unavailable"] > 0),
            ("loader_discovery", not loader_discovery_complete(evidence["loader_discovery"])),
            ("scheduling.terminal_drain_truncated", scheduling["terminal_drain_truncated"] is True),
            (
                "scheduling.sink_dropped_bytes",
                stdout_data_sink and scheduling["sink_dropped_bytes"] > 0,
            ),
            # DR-RETRO-C6-1: only the terminal trace record carries the key;
            # a capped line stream is short even behind a proven drain.
            ("trace_truncated", evidence.get("trace_truncated") is True),
            # v0.7.2 metrics disclosure: descendant gaps gate every
            # lane, metrics included. Both current lanes carry the
            # key; retained v0.7.1 metrics never reach this recompute.
            ("pid_descendant_gaps", evidence["pid_descendant_gaps"] > 0),
        ],
        "attribution": [
            ("semantic_unverified_slots", evidence["semantic_unverified_slots"] > 0),
            ("aliased", bool(evidence["aliased"])),
            ("module_ambiguous", evidence["module_ambiguous"] > 0),
            ("module_unresolved_slots",
             evidence.get("module_unresolved_counted_slots",
                          evidence["module_unresolved_slots"]) > 0),
            ("unregistered_mechanisms", evidence["unregistered_mechanisms"] > 0),
            ("unpublished_mechanisms", evidence["unpublished_mechanisms"] > 0),
            ("discovery_conflicts", evidence["discovery_conflicts"] > 0),
            ("discovery_uncorroborated", evidence["discovery_uncorroborated"] > 0),
        ],
        "semantics": [
            (name, evidence[name] > 0)
            for name in (
                "semantic_capture_failures", "template_tail_failures",
                "process_tracking_failures", "process_tracking_evictions",
                "state_reconciliations", "session_cancel_ambiguities",
                "session_cancel_unknown_flags", "operation_state_imports",
                "auth_state_ambiguities", "async_target_failures", "async_orphans",
                "async_duplicates", "async_evictions", "fork_state_ambiguities",
                "semantic_state_drops", "mechanism_id_overflow",
                "semantic_history_drops", "pending_at_end",
            )
        ] + [
            ("templates_truncated", evidence["templates_truncated"] is True),
            ("shape_decode_total_failures", evidence["shape_decode_total_failures"] > 0),
        ],
    }
    if profile:
        selection = evidence["interface_selection"]
        gates["observation"] += [
            ("interface_selection", not selection_observation_complete(selection)),
            ("multi_rebuild_gaps", evidence["multi_rebuild_gaps"] > 0),
        ]
        gates["attribution"].append((
            "interface_selection.selection_count_only",
            any(t["authority"] == "selection_count_only" for t in selection["tuples"]),
        ))
    collection = evidence.get("counter_collection")
    if collection is not None:
        gates["observation"].append((
            "counter_collection", collection["status"] == "stale" or collection["discontinuity"]
            or "bank_gaps" in collection or "rv_lower_bound" in collection,
        ))
    if evidence.get("legacy_collection") is not None:
        gates["observation"].append(("legacy_collection", True))
    if evidence.get("snapshot_failure") is not None:
        gates["observation"].append(("snapshot_failure", True))
    causes = {name: [cause for cause, hit in gate if hit] for name, gate in gates.items()}
    if causes["semantics"]:
        semantics = "degraded"
    elif exact_equal(evidence["slots"], 0) or evidence["semantic_unverified_slots"] >= evidence["slots"]:
        semantics = "not_applicable"
    else:
        semantics = "complete"
    return {
        "observation": {
            "status": "lossy" if causes["observation"] else "exact",
            "causes": causes["observation"],
        },
        "attribution": {
            "status": "withheld" if causes["attribution"] else "attested",
            "causes": causes["attribution"],
        },
        "semantics": {"status": semantics, "causes": causes["semantics"]},
        "open_calls": evidence["in_flight_at_end"],
        "settlement": "proven" if evidence["drain_proven"] is True else "unproven",
        "stdout_data_sink": stdout_data_sink,
    }


def expected_verdict_detail(classes):
    """`verdict_detail` is a function of the classes alone."""
    if classes["observation"]["causes"] or classes["semantics"]["causes"]:
        return "concrete_gap"
    if classes["attribution"]["causes"]:
        return "attribution_only"
    return "clean_proven" if classes["settlement"] == "proven" else "clean_but_unproven"


def exact_verdict_classes(evidence):
    """Refuse any document whose verdict disagrees with its own counters."""
    for key in ("semantic_unverified_slots", "unprotected_live_windows", "module_unresolved_slots"):
        require(u64(evidence[key]), f"invalid {key}: {evidence[key]!r}")
    classes = evidence["gap_classes"]
    require(isinstance(classes, dict), f"invalid gap_classes: {classes!r}")
    exact_keys(classes, GAP_CLASS_KEYS, "gap_classes")
    expected = expected_gap_classes(evidence)
    require(exact_equal(classes, expected), f"gap_classes disagree with the counters: want {expected}, got {classes}")
    detail = expected_verdict_detail(expected)
    require(
        exact_equal(evidence["verdict_detail"], detail),
        f"verdict_detail disagrees with the counters: want {detail!r}, got {evidence['verdict_detail']!r}",
    )
    if detail in ("concrete_gap", "attribution_only"):
        require(evidence["completeness"] == "PARTIAL", f"{detail} cannot be COMPLETE")


def settle_fixture_verdict(document):
    """Self-test helper: recompute a fixture's classes and detail in place,
    the way the producer's verdict does, so positive fixtures stay
    self-consistent after they are shaped. Never used on real input."""
    evidence = document["evidence"] if "evidence" in document else document
    if not VERDICT_CLASS_KEYS <= set(evidence):
        return document
    try:
        classes = expected_gap_classes(evidence)
    except (AssertionError, KeyError, TypeError, AttributeError):
        return document
    evidence["gap_classes"] = classes
    evidence["verdict_detail"] = expected_verdict_detail(classes)
    return document


def expected_terminal_completeness(evidence):
    """The sealed terminal verdict: COMPLETE exactly for a clean document
    whose drain the stop gate proved (owner ruling B), PARTIAL otherwise.
    A truncated trace is never COMPLETE (DR-RETRO-C6-1)."""
    if (
        evidence.get("drain_proven") is True
        and evidence.get("verdict_detail") == "clean_proven"
        and evidence.get("trace_truncated") is not True
    ):
        return "COMPLETE"
    return "PARTIAL"


def exact_stop_quiescence(evidence):
    """SG-T7B: `drain_proven` may only come from a proven quiescence with
    neither post-Q flag set; a post-Q flag only exists after a proven Q."""
    stop = evidence["stop_quiescence"]
    require(isinstance(stop, dict), f"invalid stop_quiescence: {stop!r}")
    exact_keys(stop, STOP_QUIESCENCE_KEYS, "stop_quiescence")
    require(stop["state"] in STOP_QUIESCENCE_STATES, f"invalid stop_quiescence.state: {stop!r}")
    for flag in ("post_q_events", "post_q_discovery"):
        require(stop[flag] is True or stop[flag] is False, f"invalid stop_quiescence.{flag}: {stop!r}")
        require(
            not stop[flag] or stop["state"] == "proven",
            f"stop_quiescence.{flag} without a proven quiescence: {stop!r}",
        )
    if evidence["drain_proven"] is True:
        require(
            stop["state"] == "proven" and not stop["post_q_events"] and not stop["post_q_discovery"],
            f"drain_proven needs a proven quiescence with no post-Q record: {stop!r}",
        )


def exact_terminal_verdict(evidence):
    """SYSPLAN residual terminal split (F-02) + durable override (F-01),
    handoff PID (F-15), and environment snapshot (F-26).

    The oracle gates COMPLETE on the settlement latch exactly like the
    producer's terminal seal: COMPLETE requires `drain_proven` and
    `clean_proven`; anything else is PARTIAL with the detail saying
    whether the run was clean-but-unproven or had a concrete gap. The
    latch itself must come from a proven stop-gate quiescence (SG-T7B).
    """
    require(
        evidence["completeness"] in {"COMPLETE", "PARTIAL"},
        f"invalid completeness: {evidence['completeness']!r}",
    )
    require(
        evidence["drain_proven"] is True or evidence["drain_proven"] is False,
        f"invalid drain_proven: {evidence['drain_proven']!r}",
    )
    detail = evidence["verdict_detail"]
    require(detail in VERDICT_DETAILS, f"invalid verdict_detail: {detail!r}")
    exact_stop_quiescence(evidence)
    exact_verdict_classes(evidence)
    require(
        evidence["completeness"] == expected_terminal_completeness(evidence),
        f"completeness disagrees with the sealed verdict: {evidence['completeness']!r}",
    )
    if evidence["completeness"] == "COMPLETE":
        require(
            evidence["drain_proven"] is True,
            "COMPLETE requires a proven terminal drain",
        )
        require(detail == "clean_proven", f"COMPLETE needs clean_proven: {detail!r}")
    elif detail == "clean_but_unproven":
        require(
            evidence["drain_proven"] is False,
            "clean_but_unproven needs an unproven drain",
        )
    override = evidence["uretprobe_override"]
    if override is not None:
        exact_keys(override, {"flag", "reason"}, "uretprobe_override")
        require(
            override["flag"] == URETPROBE_OVERRIDE_FLAG,
            f"invalid uretprobe_override.flag: {override!r}",
        )
        require(
            isinstance(override["reason"], str) and override["reason"],
            f"invalid uretprobe_override.reason: {override!r}",
        )
    pidns = evidence["pid_namespace"]
    exact_keys(pidns, PID_NAMESPACE_KEYS, "pid_namespace")
    require(
        pidns["observer"] in PID_NAMESPACE_OBSERVERS
        and pidns["kernel_pids"] == "initial"
        and pidns["proc_pids"] in PID_NAMESPACE_PROC_PIDS,
        f"invalid pid_namespace: {pidns!r}",
    )
    pid = evidence["handoff_child_pid"]
    require(
        pid is None or (u64(pid) and 0 < pid <= U32_MAX),
        f"invalid handoff_child_pid: {pid!r}",
    )
    if "child_still_running" in evidence:
        require(
            exact_equal(pid is None, evidence["child_still_running"] is not True),
            "handoff_child_pid disagrees with child_still_running",
        )
    else:
        require(pid is None, "handoff PID outside the run lane")
    env = evidence["p11scope_env"]
    require(isinstance(env, list), f"p11scope_env must be a list: {env!r}")
    seen = set()
    for item in env:
        exact_keys(item, {"name", "effect", "value"}, "p11scope_env item")
        require(item["name"] in P11SCOPE_ENV_VARS, f"unknown env switch: {item!r}")
        require(item["name"] not in seen, f"duplicate env switch: {item!r}")
        seen.add(item["name"])
        require(
            isinstance(item["effect"], str) and item["effect"],
            f"invalid env effect: {item!r}",
        )
        require(
            item["value"] is None or isinstance(item["value"], str),
            f"invalid env value: {item!r}",
        )


def exact_identity(carrier):
    require(
        isinstance(carrier["dev"], list)
        and len(carrier["dev"]) == 2
        and all(u64(part) for part in carrier["dev"]),
        f"invalid object device: {carrier}",
    )
    require(u64(carrier["ino"], positive=True), f"invalid object inode: {carrier}")
    require(digest_ok(carrier), f"invalid object digest: {carrier}")
    require(
        "build_id" not in carrier or build_id_ok(carrier["build_id"]),
        f"invalid object build ID: {carrier}",
    )


def exact_full_identity(carrier):
    require("build_id" in carrier, f"full identity omits build ID: {carrier}")
    exact_identity(carrier)


def exact_module_row_identity(module, row=None):
    """A discovery/module row's identity: pinned rows carry the full
    digest; a learned note that never joined a pin publishes its row
    without one (never an invented digest), covered by the named
    minimal-row gap the discovery row itself carries. `row` is the
    evidence.discovery[] row (the module itself when the module is one);
    a digest-less module with no row to cover it stays rejected, and so
    does one whose row carries any other gap — including the
    unjoined-note reason, which keeps its pin's digest. The covering row
    is prearm-sourced: only the terminal learned-note publisher emits
    digest-less rows, so a scan- or manifest-sourced row without a
    digest is producer corruption, never a minimal row."""
    if row is None:
        row = module
    if module["sha256"] is not None:
        exact_full_identity(module)
        return
    require(
        "prearm" in (row.get("sources") or []),
        f"digest-less non-prearm module row: {module}",
    )
    reasons = {skip["reason"] for skip in row.get("skipped", [])}
    require(
        reasons & MINIMAL_ROW_GAP_REASONS,
        f"digest-less module row without a minimal-row gap: {module}",
    )
    require("build_id" in module, f"full identity omits build ID: {module}")
    require(
        isinstance(module["dev"], list)
        and len(module["dev"]) == 2
        and all(u64(part) for part in module["dev"]),
        f"invalid object device: {module}",
    )
    require(u64(module["ino"], positive=True), f"invalid object inode: {module}")
    require(build_id_ok(module["build_id"]), f"invalid object build ID: {module}")


def exact_sources(carrier):
    require(
        carrier["sources"] in ALLOWED_SOURCE_ARRAYS,
        f"invalid discovery sources: {carrier}",
    )


def semantic_join_eligible(function, module, *, has_manifest_object_fallback):
    """Whether unchanged v2 evidence authorizes semantic consumer joins."""
    if (
        has_manifest_object_fallback
        or function["module"] is None
        or function["module_ambiguous"]
        or function["aliased"]
    ):
        return False
    sources = module["sources"]
    outcomes = set(module["corroboration"])
    if sources == ["manifest"]:
        return True
    if sources == ["scan"]:
        # Controller ruling 00:20 (v0.7.1): scan-only joins follow the
        # mechanisms ruling — layout evidence (interface linkage, sole
        # complete table, typed getter export) authorizes the join, the
        # same ground the verdict rule accepts; a scan-only module
        # without it stays ineligible.
        return not scan_only_module_lacks_layout_evidence(module)
    return (
        sources == ["scan", "manifest"]
        and "agreed" in outcomes
        and not outcomes.intersection({"conflict", "identity_mismatch", "object_fallback"})
    )


def exact_prearm_keys(module):
    """Packet 6.13 additive keys: `watch`, `attached_at_ns`,
    `unobserved_windows`, plus the additive first-attach keys
    `first_attached_at_ns` and `first_attach_points`, the learned
    `first_loaded_by`, and the per-module `coverage_retired_folded`
    count. `watch` is pre-arm-only; present keys must match
    their frozen shapes. The first-attach instant keeps its declared-set
    meaning (the latest endpoint's first attach) and never follows a known
    current attach; each point is the earliest stamp at its endpoint's file
    offset over the endpoint keys plus every slot of the module there, so
    the instant needs the points and no point follows it."""
    if "watch" in module:
        watch = module["watch"]
        require(
            isinstance(watch, dict)
            and {"since_ns", "state"} <= set(watch)
            and set(watch) <= WATCH_KEYS,
            f"invalid watch keys: {module}",
        )
        require(
            watch["state"] in ALLOWED_WATCH_STATES,
            f"invalid watch state: {module}",
        )
        require(
            watch["since_ns"] is None or u64(watch["since_ns"]),
            f"invalid watch since_ns: {module}",
        )
        if "until_ns" in watch:
            require(u64(watch["until_ns"]), f"invalid watch until_ns: {module}")
        if "ended_by" in watch:
            require(
                watch["ended_by"] in ALLOWED_WATCH_ENDS,
                f"invalid watch ended_by: {module}",
            )
        if "changed" in watch:
            changed = watch["changed"]
            require(
                isinstance(changed, dict) and set(changed) == WATCH_CHANGED_KEYS,
                f"invalid watch changed keys: {module}",
            )
            require(
                u64(changed["last_ok_ns"])
                and u64(changed["detected_ns"])
                and u64(changed["previous_ino"])
                and changed["last_ok_ns"] <= changed["detected_ns"],
                f"invalid watch changed bracket: {module}",
            )
        # Interval ordering and state/end coherence. The legitimate
        # clock-unknown end (`ended` + `attached`, no stamps) stays valid:
        # only invented or contradictory shapes are rejected.
        since = watch["since_ns"]
        until = watch.get("until_ns")
        state = watch["state"]
        ended_by = watch.get("ended_by")
        if since is not None and until is not None:
            require(since <= until, f"invalid watch interval: {module}")
        if state in ("armed", "armed_idle"):
            require(since is not None, f"invalid watch arm: {module}")
        if state in ("pinned_unarmed", "unavailable"):
            require(since is None, f"invalid watch arm: {module}")
        if state == "ended":
            require(ended_by is not None, f"invalid watch end: {module}")
        if ended_by is not None:
            require(
                state in ("ended", "armed_idle"),
                f"invalid watch end: {module}",
            )
        if state == "armed_idle" and ended_by is not None:
            require(
                ended_by in ("scope_end", "stop"),
                f"invalid watch end: {module}",
            )
        if until is not None:
            require(ended_by is not None, f"invalid watch end: {module}")
        if "changed" in watch:
            require(
                state == "ended" and ended_by == "object_changed",
                f"invalid watch changed: {module}",
            )
    if "attached_at_ns" in module:
        attached = module["attached_at_ns"]
        require(
            attached is None or u64(attached),
            f"invalid attached_at_ns: {module}",
        )
    if "first_attached_at_ns" in module:
        first = module["first_attached_at_ns"]
        require(u64(first), f"invalid first_attached_at_ns: {module}")
        # A replacement attach that failed after the first complete attach
        # leaves the current instant null; a known one never precedes the
        # first.
        attached = module.get("attached_at_ns")
        require(
            attached is None or first <= attached,
            f"first_attached_at_ns after attached_at_ns: {module}",
        )
    if "first_attach_points" in module:
        points = module["first_attach_points"]
        require(
            isinstance(points, list) and points,
            f"invalid first_attach_points: {module}",
        )
        for point in points:
            require(
                isinstance(point, dict) and set(point) == FIRST_ATTACH_POINT_KEYS,
                f"invalid first attach point keys: {module}",
            )
            require(
                u64(point["file_offset"])
                and u64(point["attached_ns"])
                and (
                    point["began_ns"] is None
                    or (u64(point["began_ns"]) and point["began_ns"] <= point["attached_ns"])
                ),
                f"invalid first attach point: {module}",
            )
    if "first_attached_at_ns" in module:
        # Assembled together: the module instant is the latest endpoint's
        # first attach and each point the earliest stamp at an endpoint
        # offset (a second pinned identity of the same file may attach
        # first), so the instant needs the points and no point follows it
        # (nor, with the check above, a known current attach). It may
        # exceed every point.
        points = module.get("first_attach_points")
        require(
            isinstance(points, list)
            and points
            and max(point["attached_ns"] for point in points) <= module["first_attached_at_ns"],
            f"a first attach point follows first_attached_at_ns: {module}",
        )
    if "unobserved_windows" in module:
        windows = module["unobserved_windows"]
        require(isinstance(windows, list), f"invalid unobserved_windows: {module}")
        for window in windows:
            require(
                isinstance(window, dict) and set(window) == UNOBSERVED_WINDOW_KEYS,
                f"invalid unobserved window keys: {module}",
            )
            require(
                u64(window["start_ns"])
                and u64(window["end_ns"])
                and window["start_ns"] <= window["end_ns"]
                and window["reason"] in ALLOWED_UNOBSERVED_REASONS,
                f"invalid unobserved window: {module}",
            )
    if any(
        window.get("reason") == "coverage_retired"
        for window in module.get("unobserved_windows", [])
    ):
        # The producer emits the folded count beside every
        # `coverage_retired` window: a window without the key is a
        # dropped disclosure.
        require(
            "coverage_retired_folded" in module,
            f"missing coverage_retired_folded: {module}",
        )
    if "coverage_retired_folded" in module:
        # Retires of this module folded into its last `coverage_retired`
        # window past the per-module cap: a u64, 0 when none folded.
        require(
            u64(module["coverage_retired_folded"]),
            f"invalid coverage_retired_folded: {module}",
        )
    if "first_loaded_by" in module:
        by = module["first_loaded_by"]
        require(
            isinstance(by, dict) and set(by) == FIRST_LOADED_BY_KEYS,
            f"invalid first_loaded_by keys: {module}",
        )
        require(
            (by["exe"] is None) != (by["exe_unknown_reason"] is None),
            f"first_loaded_by names exe or its reason, never both: {module}",
        )
        require(
            (by["exe"] is None or isinstance(by["exe"], str))
            and by["exe_unknown_reason"] in (LOADER_EXE_UNKNOWN_REASONS | {None}),
            f"invalid first_loaded_by loader: {module}",
        )
        require(
            u64(by["pre_attach_loads"]),
            f"invalid first_loaded_by loads: {module}",
        )


def scan_table_layout_evidence(table):
    """Whether one scan table carries standard-layout evidence.

    Controller ruling 00:20 (v0.7.1): the scan-only verdict follows the
    mechanisms ruling — a standard provider admitted by scan with layout
    evidence (interface linkage, sole complete table, typed getter export)
    is not PARTIAL on that ground. The oracle sees the JSON evidence
    only: `interface` linkage IS the interface leg (the provider's own
    "PKCS 11" record names this table, so no export count is required),
    while a fully export-verified table on a non-heuristic linkage is the
    visible proxy for the sole-complete / typed-getter-export legs (a
    live return outranks `exports` without erasing the agreement behind
    it). Anything else — heuristic, partial or unwitnessed agreement, an
    empty table — fails closed: no layout evidence.
    """
    if table.get("linkage") == "interface":
        return True
    entries = table.get("entries")
    agreeing = table.get("exports_agreeing")
    return (
        table.get("linkage") in ("exports", "live_return")
        and u64(entries, positive=True)
        and type(agreeing) is int
        and exact_equal(agreeing, entries)
    )


def scan_only_module_lacks_layout_evidence(module):
    """Whether a scan-only module has no layout evidence for some table."""
    tables = [table for table in module["tables"] if table.get("source") == "scan"]
    return not tables or not all(map(scan_table_layout_evidence, tables))


def exact_discovery_semantics(evidence):
    conflicts = 0
    for module in evidence["discovery"]:
        require(
            {"sources", "corroborated", "corroboration", "tables"} <= set(module),
            f"incomplete discovery module: {module}",
        )
        exact_sources(module)
        require(isinstance(module["corroborated"], bool), module)
        outcomes = module["corroboration"]
        require(isinstance(outcomes, list) and outcomes, f"invalid corroboration: {module}")
        require(
            all(outcome in ALLOWED_CORROBORATION for outcome in outcomes),
            f"invalid corroboration: {module}",
        )
        outcome_set = set(outcomes)
        sources = module["sources"]
        if sources == ["scan"]:
            source_outcomes_ok = outcomes == ["single_source"] or outcome_set <= {
                "identity_mismatch",
                "object_fallback",
            }
        elif sources == ["manifest"]:
            source_outcomes_ok = outcome_set == {"uncorroborated"}
        elif sources == ["prearm"]:
            # Packet 6.13: a pin is custody, never coverage — pre-arm-only
            # reads uncorroborated, like manifest-only.
            source_outcomes_ok = outcome_set == {"uncorroborated"}
        elif sources == ["manifest", "prearm"]:
            # No scan pairing (else "scan" would be a source), so every
            # manifest outcome is uncorroborated and pre-arm adds none.
            source_outcomes_ok = outcome_set == {"uncorroborated"}
        else:
            source_outcomes_ok = not outcome_set.intersection(
                {"single_source", "uncorroborated"}
            ) and bool(outcome_set.intersection({"agreed", "conflict", "scan_empty"}))
        require(
            source_outcomes_ok,
            f"corroboration disagrees with exact sources: {module}",
        )
        comparable = bool(outcome_set.intersection(COMPARABLE_CORROBORATION))
        require(
            exact_equal(module["corroborated"], comparable),
            f"corroborated disagrees with exact outcomes: {module}",
        )
        conflicts += outcomes.count("conflict")
        for table in module["tables"]:
            source = table["source"]
            require(source in ALLOWED_TABLE_SOURCES, f"invalid table source: {table}")
            require(source in module["sources"], f"table source absent from module: {module}")
        exact_prearm_keys(module)
    require(
        exact_equal(evidence["discovery_conflicts"], conflicts),
        f"discovery_conflicts: want {conflicts}, got {evidence['discovery_conflicts']}",
    )
    if any(
        module["sources"] == ["scan"] and scan_only_module_lacks_layout_evidence(module)
        for module in evidence["discovery"]
    ):
        require(
            evidence["completeness"] == "PARTIAL",
            "scan-only semantic evidence cannot be COMPLETE",
        )


def exact_counters(evidence, allowances=None):
    allowances = allowances or {}
    unknown = set(allowances) - set(COUNTERS)
    require(not unknown, f"unknown evidence allowances: {sorted(unknown)}")
    for name in COUNTERS:
        wanted = allowances.get(name, 0)
        require(u64(evidence[name]), f"{name}: invalid counter {evidence[name]!r}")
        require(exact_equal(evidence[name], wanted), f"{name}: want {wanted}, got {evidence[name]}")


def exact_manifest_object_fallbacks(evidence):
    """Every stale object is bound to one scan-opened identity, never a path."""
    exact_discovery_semantics(evidence)
    fallbacks = evidence["manifest_object_fallbacks"]
    require(isinstance(fallbacks, list), "manifest_object_fallbacks is not an array")
    require(
        len(fallbacks) <= MAX_MANIFEST_OBJECT_FALLBACKS,
        f"too many manifest object fallbacks: {len(fallbacks)}",
    )
    scan_identities = set()
    for module in evidence["discovery"]:
        require(
            {"sources", "objects", "corroborated", "corroboration", "skipped"} <= set(module),
            f"incomplete discovery module: {module}",
        )
        exact_sources(module)
        exact_module_row_identity(module)
        nested_skips = module["skipped"]
        require(isinstance(nested_skips, list), f"module skips are not an array: {module}")
        for skip in nested_skips:
            bounded_skip(skip)
            require(
                skip in evidence["skipped"],
                f"module skip is absent from top-level evidence: {skip}",
            )
        if "scan" in module["sources"]:
            scan_identities.add((tuple(module["dev"]), module["ino"], module["sha256"]))
        for carrier in module["objects"]:
            exact_sources(carrier)
            exact_full_identity(carrier)
            if "scan" in carrier["sources"]:
                scan_identities.add(
                    (tuple(carrier["dev"]), carrier["ino"], carrier["sha256"])
                )

    seen_objects = set()
    seen_replacements = set()
    for fallback in fallbacks:
        require(
            set(fallback) == {"manifest", "object", "reason", "replacement"},
            f"unexpected manifest fallback shape: {fallback}",
        )
        manifest, object_id = fallback["manifest"], fallback["object"]
        require(
            isinstance(manifest, int)
            and not isinstance(manifest, bool)
            and 0 <= manifest <= 0xFFFFFFFF,
            f"invalid manifest fallback ordinal: {fallback}",
        )
        require(
            isinstance(object_id, int) and not isinstance(object_id, bool) and 0 <= object_id < 512,
            f"invalid manifest object id: {fallback}",
        )
        require(fallback["reason"] in MANIFEST_STALE_REASONS, fallback)
        replacement = fallback["replacement"]
        require(set(replacement) == {"dev", "ino", "sha256"}, fallback)
        exact_identity(replacement)
        identity = (
            tuple(replacement["dev"]),
            replacement["ino"],
            replacement["sha256"],
        )
        require(identity in scan_identities, f"fallback is not scan-owned: {fallback}")
        require(
            (manifest, object_id) not in seen_objects,
            f"duplicate manifest object fallback: {fallback}",
        )
        require(
            identity not in seen_replacements,
            f"one scan object cannot hide two stale objects: {fallback}",
        )
        seen_objects.add((manifest, object_id))
        seen_replacements.add(identity)

    for module in evidence["discovery"]:
        fallback_outcomes = module["corroboration"].count("object_fallback")
        if fallback_outcomes:
            identity = (tuple(module["dev"]), module["ino"], module["sha256"])
            require(
                exact_equal(fallback_outcomes, 1) and identity in seen_replacements,
                f"object_fallback has no exact replacement evidence: {module}",
            )

    # This relation is deliberately one-way. A fallback for a dependency has no
    # public function/module relation in v2, so requiring every fallback to
    # render an `object_fallback` outcome would invent unsafe reverse evidence.
    # Consumers instead make all semantic joins ineligible when any fallback is
    # present (see `semantic_join_eligible`).

    standalone = sum(
        ("manifest" in module["sources"] or "prearm" in module["sources"])
        and not module["corroborated"]
        for module in evidence["discovery"]
    )
    ignored_manifests = sum(
        outcome == "identity_mismatch"
        for module in evidence["discovery"]
        for outcome in module["corroboration"]
    )
    expected = standalone + ignored_manifests + len(fallbacks)
    require(
        exact_equal(evidence["discovery_uncorroborated"], expected),
        f"discovery_uncorroborated: want {expected}, got {evidence['discovery_uncorroborated']}",
    )


def surface_signature(evidence):
    surfaces = evidence["surfaces"]
    # No emptiness assert: an empty list already fails the exact Counter
    # equality at every call site, which prints the surfaces.
    require(
        all(surface["acquisition"] == "ok" for surface in surfaces),
        f"surface acquisition failure: {surfaces}",
    )
    # Deliberately blind to source: the version-matrix lanes pin every
    # source label in exact_canary_surface_records (their counter-neutrality
    # self-tests pin this layering), while single-table lanes pin sources
    # in exact_single_table_sources below. A new exact_shape lane must pin
    # sources one of those two ways; (walk, functions) alone never suffices.
    return Counter((surface["walk"], surface["functions"]) for surface in surfaces)


# SoftHSM table versions a clean or single-table induced lane may scan. A
# label is derived from the document's own scan tables only inside this
# admitted set; anything else is refused, never echoed into an expectation.
ADMITTED_SCAN_TABLE_VERSIONS = frozenset({(2, 40), (3, 2)})


def exact_single_table_sources(evidence):
    """Pin every surface source on single-table SoftHSM-style lanes.

    One legacy row per manifest table plus one scan row per scan table;
    each scan label names its table's own admitted version under the
    table's module path. Refuses (never echoes) unadmitted versions.
    """
    manifest_tables = [
        table
        for module in evidence["discovery"]
        for table in module["tables"]
        if table.get("source") == "manifest"
    ]
    scan_tables = [
        table
        for module in evidence["discovery"]
        for table in module["tables"]
        if table.get("source") == "scan"
    ]
    for table in manifest_tables:
        require(
            exact_equal(table.get("entries"), 68),
            f"manifest table is not a 68-entry table: {table!r}",
        )
    wanted = Counter({("legacy_function_list", "full", 68): len(manifest_tables)})
    for table in scan_tables:
        version = table.get("version")
        require(
            isinstance(version, list)
            and len(version) == 2
            and all(type(value) is int for value in version)
            and tuple(version) in ADMITTED_SCAN_TABLE_VERSIONS,
            f"scan table version is not an admitted SoftHSM table: {table!r}",
        )
        require(
            exact_equal(table.get("entries"), 68),
            f"scan table is not a 68-entry table: {table!r}",
        )
        path = next(
            module["path"]
            for module in evidence["discovery"]
            if table in module["tables"]
        )
        wanted[(f"{path} table {version[0]}.{version[1]}", "full", 68)] += 1
    actual = Counter(
        (surface["source"], surface["walk"], surface["functions"])
        for surface in evidence["surfaces"]
    )
    require(exact_equal(actual, wanted), f"unexpected surface sources: {evidence['surfaces']!r}")


def exact_g1_surface_sources(evidence):
    """Pin every G1 surface source: the manifest legacy walk, the v30
    interface walk, the null-list interface nothing is walked from, and
    one scan walk per provider table under the observed path. The vendor
    interface (index 1) carries no surface; vendor_interfaces counts it.
    """
    path = evidence["discovery"][0]["path"]
    wanted = Counter(
        {
            ("legacy_function_list", "full", 68): 1,
            ("interface[0] exact_standard", "full", 92): 1,
            ("interface[2] exact_standard", "not_walked", 0): 1,
            (f"{path} table 2.40", "full", 68): 1,
            (f"{path} table 3.0", "full", 92): 1,
        }
    )
    actual = Counter(
        (surface["source"], surface["walk"], surface["functions"])
        for surface in evidence["surfaces"]
    )
    require(exact_equal(actual, wanted), f"unexpected G1 surface sources: {evidence['surfaces']!r}")


def table_signature(evidence):
    # No one-provider assert: the shape caller runs behind its kept one
    # and the row caller behind the induced head / canary shape.
    return Counter(
        (table["source"], tuple(table["version"]), table["entries"])
        for table in evidence["discovery"][0]["tables"]
    )


def version_canary_scan_shape(evidence, target_bits):
    """Keep the fixed matrix union exact and validate recovered raw prefixes.

    The controlled fixture's file/BSS boundary varies by ABI/linker layout.
    Same-base views require their independent export witnesses; other raw
    tables cannot overlap. Partial LP64 tails must end at the page boundary.

    Returns (surface counter, wanted tables, typed scan records): the typed
    records are the baseline scan tables plus each validated extra as
    (major, minor, walk, functions), for the exact typed surface partition.
    """
    require(len(evidence["discovery"]) == 1, "version fixture needs one provider")
    module = evidence["discovery"][0]
    tables = module["tables"]
    # Strict typed rows before any derivation: the signature and geometry
    # below index version/entries/offset, so an untyped row must be refused
    # here, never crash a Counter or a tuple() downstream.
    for table in tables:
        exact_table_row(table)
    base_tables = (VERSION_TABLES_SCANNED_IA32 if target_bits == 32
                   else VERSION_TABLES_SCANNED)
    base_surfaces = (VERSION_SURFACES_SCANNED_IA32 if target_bits == 32
                     else VERSION_SURFACES_SCANNED)
    scan_records = list(MATRIX_SCAN_BASELINE_IA32 if target_bits == 32
                        else MATRIX_SCAN_BASELINE_LP64)
    actual = table_signature(evidence)
    require(not base_tables - actual, "version fixture lost a required table")
    extra = actual - base_tables
    for (source, version, count), multiplicity in extra.items():
        allowed = (exact_equal(version, (3, 1)) and 0 < count <= 92 if target_bits == 64
                   else (version, count) in {((3, 2), 68), ((4, 0), 68), ((4, 0), 92)})
        require(source == "scan" and exact_equal(multiplicity, 1) and allowed,
                "unrelated or duplicate version fixture table")
    if target_bits == 64:
        counts = sorted(count for (_, _, count) in extra)
        require(len(counts) <= 1 or (len(counts) == 2 and exact_equal(counts[0], 68) and counts[1] >= 70),
                "unrelated terminal fixture prefixes")

    word = target_bits // 8
    groups = {}
    raw = [table for table in tables if table["source"] == "scan"]
    for table in raw:
        offset, count = table.get("file_offset"), table["entries"]
        require(u64(offset) and exact_equal(offset % word, 0), "invalid raw table offset")
        end = offset + word * (count + 1)
        require(u64(end), "raw table extent overflows")
        groups.setdefault(offset, []).append(table)

    def anchored(table):
        wanted = expected_scan_agreement(
            tuple(table["version"]), table["entries"])
        require(table.get("linkage") == "heuristic"
                and type(table.get("exports_agreeing")) is int
                and exact_equal(table["exports_agreeing"], wanted),
                "recovered fixture prefix lacks its independent export witness")

    for views in groups.values():
        if len(views) == 1:
            continue
        ordered_views = sorted(views, key=lambda table: table["entries"])
        version = [3, 1] if target_bits == 64 else [4, 0]
        # The three fixture exports occupy ordinals3,68,69: a69-word
        # observation cannot witness the third export at ordinal69.
        require(len(ordered_views) == 2 and all(exact_equal(table["version"], version) for table in views)
                and exact_equal(ordered_views[0]["entries"], 68) and 70 <= ordered_views[1]["entries"] <= 92,
                "duplicate or conflicting same-base fixture views")
        anchored(ordered_views[0])
        anchored(ordered_views[1])
    ordered = sorted((offset, max(offset + word * (table["entries"] + 1) for table in views))
                     for offset, views in groups.items())
    require(all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:])),
            "duplicate or overlapping raw fixture tables")
    if not extra:
        return base_surfaces, base_tables, scan_records

    added_surfaces = Counter()
    for prefix in raw:
        version, count = tuple(prefix["version"]), prefix["entries"]
        if ("scan", version, count) not in extra:
            continue
        offset = prefix["file_offset"]
        paired = len(groups[offset]) == 2
        walk = "known_prefix" if target_bits == 32 or paired or count < 92 else "full"
        if target_bits == 64:
            require(exact_equal(offset, ordered[-1][0]), "fixture prefix is not the terminal raw table")
            if count < 92 and not (paired and exact_equal(count, 68)):
                page = os.sysconf("SC_PAGE_SIZE")
                require(exact_equal(word * (count + 1), page - offset % page),
                        "partial fixture prefix does not end at its page boundary")
        else:
            anchored(prefix)
            if exact_equal(count, 92):
                require(paired, "recovered extension lacks its same-base common prefix")
        # A complete92 row may cross pages: no VMA-end witness is published.
        require(sum(exact_equal(surface, {"source": module["path"] + f" table {version[0]}.{version[1]}",
                                "acquisition": "ok", "walk": walk, "functions": count})
                    for surface in evidence["surfaces"]) == 1,
                "recovered fixture prefix lacks its exact source surface")
        added_surfaces[walk, count] += 1
        scan_records.append((version[0], version[1], walk, count))
    return base_surfaces + added_surfaces, base_tables + extra, scan_records


def exact_shape(evidence, table_entries, slots, probes, surfaces, vendor, interface_list):
    for name, wanted in (
        ("table_entries", table_entries),
        ("slots", slots),
        ("attached_probes", probes),
        ("vendor_interfaces", vendor),
        ("interface_list", interface_list),
    ):
        # Fused u64 + strict equality (no dead guard): any u64
        # violation also fails the strict equality for int wants, so a
        # split type check would be unkilleable; the conjunction keeps
        # every refusal of both guards (and gains the strict-equality
        # refusals); no verdict flips from refuse to accept.
        require(
            (not isinstance(wanted, int) or u64(evidence[name]))
            and exact_equal(evidence[name], wanted),
            f"{name}: want {wanted!r}, got {evidence[name]!r}",
        )
    require(exact_equal(surface_signature(evidence), surfaces), f"unexpected surfaces: {evidence['surfaces']}")


def exact_matrix_observation(
    evidence, shape, *, tables, scan_records, scan_baseline, word, extras
):
    """One seam for a version-matrix observation: counts, the typed
    surface partition, the exact discovery-table signature, and full
    typed table rows. Canary lanes pass adaptive expectations from
    version_canary_scan_shape; induced G4/G5 pass the fixed LP64 shape.
    Surface rows and the table evidence rows they describe are validated
    together, never apart."""
    exact_shape(evidence, *shape)
    exact_canary_surface_records(evidence, MATRIX_MANIFEST_RECORDS, scan_records)
    exact_matrix_table_rows(
        evidence, tables, scan_baseline=scan_baseline, word=word, extras=extras
    )


def exact_canary_surface_records(evidence, manifest_records, scan_records):
    """Exact typed partition of the canary evidence surfaces.

    manifest_records are the thirteen derived (source, walk, acquisition,
    functions) rows matched by full label; scan_records are the expected
    scan tables as (major, minor, walk, functions) matched by exact full
    source equality against the observed provider path, so a row
    attributed to a different object fails. Every evidence row must be
    consumed exactly once: a mislabeled row, a duplicate, a
    scan-interface row, or any leftover fails. The deceptive interface[9]
    has no manifest record, so any interface[9] row fails as unaccounted.
    """
    # No one-provider assert: the canary entry guards it in
    # version_canary_scan_shape and the induced entry in its head, both
    # before this runs.
    modules = evidence["discovery"]
    module_path = modules[0]["path"]
    # Fused surface-shape guard (fix4): the path/type checks are each
    # vacuous alone (downstream strict comparisons refuse whatever they
    # would catch), so a split guard would be unkilleable; the
    # conjunction keeps every refusal of all three (no verdict flips
    # from refuse to accept) and is killed by a junk-key surface.
    for surface in evidence["surfaces"]:
        require(
            type(module_path) is str
            and module_path
            and set(surface) == {"source", "walk", "acquisition", "functions"}
            and type(surface["source"]) is str
            and type(surface["walk"]) is str
            and type(surface["acquisition"]) is str
            and type(surface["functions"]) is int,
            f"canary surface is not a typed record: {surface!r}",
        )
    remaining = list(evidence["surfaces"])

    def take(predicate, what):
        # Multiset consume-one: duplicate expected records (the two
        # scanned 2.40 tables) each consume one matching row; a missing
        # row fails here, an extra row fails as leftover below.
        matches = [surface for surface in remaining if predicate(surface)]
        require(matches, f"canary {what} is missing: {evidence['surfaces']!r}")
        remaining.remove(matches[0])

    for source, walk, acquisition, functions in manifest_records:
        take(
            lambda surface, source=source, walk=walk,
            acquisition=acquisition, functions=functions: (
                exact_equal(surface["source"], source)
                and exact_equal(surface["walk"], walk)
                and exact_equal(surface["acquisition"], acquisition)
                and exact_equal(surface["functions"], functions)
            ),
            f"manifest surface {source}",
        )
    for major, minor, walk, functions in scan_records:
        take(
            lambda surface, major=major, minor=minor, walk=walk,
            functions=functions: (
                surface["source"] == f"{module_path} table {major}.{minor}"
                and exact_equal(surface["walk"], walk)
                and surface["acquisition"] == "ok"
                and exact_equal(surface["functions"], functions)
            ),
            f"scan table {major}.{minor}",
        )
    # The deceptive interface[9] has no manifest record, so any
    # interface[9] row fails its take above: the exclusion is the
    # partition itself, with derive_matrix_manifest_records asserting at
    # import that no record carries it. No leftover assert: exact_shape
    # runs first with the same multiset, so a passing Counter plus
    # passing takes leave nothing over by counting.


TABLE_ROW_KEYS = frozenset(
    {"entries", "exports_agreeing", "file_offset", "linkage", "source", "version"}
)
SCAN_LINKAGE_VOCABULARY = frozenset(
    {"interface", "live_return", "manifest", "exports", "heuristic"}
)
# Exported-getter ordinals per scanned table version, from the fixture's
# fill_table calls: slot 3 always holds C_GetFunctionList, slots 68/69
# hold the interface getters exactly under anchors=1 (t30/t31/t32/
# tfuture/tunknown), while the anchors=0 tables (legacy, t240) export
# only slot 3. The producer's export_agreement counts same-target
# entries, so agreement is exactly the in-range anchor count below —
# never a loose set. The transcription oracle pins the fixture side
# (fill versions, anchor flags and assignments); this list is the
# checker's independent pin of the same truth.
MATRIX_SCAN_TABLE_ANCHORS = {
    (2, 40): (3,),
    (3, 0): (3, 68, 69),
    (3, 1): (3, 68, 69),
    (3, 2): (3, 68, 69),
    (3, 9): (3, 68, 69),
    (4, 0): (3, 68, 69),
}


def expected_scan_agreement(version, entries):
    """Exact export agreement: anchors with ordinals below entries."""
    return sum(
        anchor < entries for anchor in MATRIX_SCAN_TABLE_ANCHORS[version]
    )


# Baseline scan rows, (version, entries) -> (allowed linkages, exact
# exports_agreeing). Only (3,0,92) can be a live return: it is the one
# table BPF records name (the workload's C_GetInterface calls), and
# those records may or may not arrive, so both linkages are allowed
# (observed 97 heuristic vs 50 live_return across captures). Every other
# baseline row is sweep-only (no record can name it), single-linkage, and
# single-agreement (pure function of decoded content and the fixed
# fixture exports, BPF-independent). Agreement derives from the anchor
# list above: the same function rules baseline, paired and extra rows.
MATRIX_SCAN_ROW_CONTRACT = {
    ((2, 40), 68): (
        frozenset({"heuristic"}), expected_scan_agreement((2, 40), 68)),
    ((3, 0), 92): (
        frozenset({"heuristic", "live_return"}),
        expected_scan_agreement((3, 0), 92)),
    ((3, 1), 92): (
        frozenset({"heuristic"}), expected_scan_agreement((3, 1), 92)),
    ((3, 2), 104): (
        frozenset({"heuristic"}), expected_scan_agreement((3, 2), 104)),
    ((3, 9), 104): (
        frozenset({"heuristic"}), expected_scan_agreement((3, 9), 104)),
}


def exact_table_row(table):
    """Strict typed record: exact keys and source-independent types."""
    require(
        set(table) == TABLE_ROW_KEYS,
        f"matrix table row is not a typed record: {table!r}",
    )
    version = table["version"]
    require(
        isinstance(version, list)
        and len(version) == 2
        and all(type(part) is int and 0 <= part <= 255 for part in version),
        f"matrix table row has a bad version: {table!r}",
    )
    require(
        u64(table["entries"])
        and type(table["source"]) is str
        and type(table["linkage"]) is str
        and (table["file_offset"] is None or type(table["file_offset"]) is int)
        and (table["exports_agreeing"] is None
             or u64(table["exports_agreeing"])),
        f"matrix table row has untyped fields: {table!r}",
    )
    require(
        table["file_offset"] is None or u64(table["file_offset"]),
        f"matrix table row file_offset outside u64: {table!r}",
    )


def exact_scan_baseline_row(table, key):
    """One baseline scan row: linkage in its allowed set, agreement exact."""
    linkages, agreeing = MATRIX_SCAN_ROW_CONTRACT[key]
    require(
        table["linkage"] in SCAN_LINKAGE_VOCABULARY
        and table["linkage"] in linkages,
        f"matrix scan table has unallowed linkage: {table!r}",
    )
    require(
        exact_equal(table["exports_agreeing"], agreeing),
        f"matrix scan table has wrong export agreement: {table!r}",
    )


def exact_scan_extra_row(table):
    """One adaptive extra row: sweep-only linkage, exact derived agreement."""
    require(
        table["linkage"] in SCAN_LINKAGE_VOCABULARY
        and table["linkage"] == "heuristic",
        f"matrix scan extra has unallowed linkage: {table!r}",
    )
    version = tuple(table["version"])
    require(
        exact_equal(
            table["exports_agreeing"], expected_scan_agreement(version, table["entries"])
        ),
        f"matrix scan extra has wrong export agreement: {table!r}",
    )


def exact_matrix_table_rows(evidence, wanted, *, scan_baseline, word, extras):
    """Full typed table evidence: every row strict-typed; the array runs
    scan block then manifest block (producer order); manifest rows
    ordered-exact; scan baseline rows exact per-row; scan offsets
    present, aligned, strictly ascending and non-overlapping (induced
    lanes, exact shape) or multiset-matched with adaptive extras
    (canary lanes, whose extras interleave). `extras` is None
    (forbidden) or "canary". Malformed, extra, missing, misordered or
    misplaced rows fail."""
    # No one-provider assert: the canary entry guards it in
    # version_canary_scan_shape and the induced entry in its head.
    tables = evidence["discovery"][0]["tables"]
    for table in tables:
        exact_table_row(table)
    require(
        exact_equal(table_signature(evidence), wanted),
        f"unexpected discovery tables: {evidence['discovery']}",
    )
    # No source-vocabulary assert: the signature keys include the source,
    # so any row outside scan/manifest already failed as a Counter
    # mismatch; the partition below only ever sees known sources.
    require(
        all(key in MATRIX_SCAN_ROW_CONTRACT for key in scan_baseline),
        f"matrix scan baseline escapes the row contract: {scan_baseline!r}",
    )
    scan = [table for table in tables if table["source"] == "scan"]
    manifest = [table for table in tables if table["source"] == "manifest"]
    require(
        [table["source"] for table in tables]
        == ["scan"] * len(scan) + ["manifest"] * len(manifest),
        f"matrix tables misordered across sources: {[table['source'] for table in tables]!r}",
    )
    require(
        exact_equal(manifest, MATRIX_MANIFEST_TABLES),
        f"matrix manifest tables differ: {manifest!r}",
    )
    scan_keys = [(tuple(table["version"]), table["entries"]) for table in scan]
    if extras is None:
        require(
            exact_equal(scan_keys, scan_baseline),
            f"matrix scan tables differ: {scan_keys!r}",
        )
        for table, key in zip(scan, scan_baseline):
            exact_scan_baseline_row(table, key)
        offsets = [table["file_offset"] for table in scan]
        require(
            all(type(offset) is int for offset in offsets),
            f"matrix scan tables lack file offsets: {scan!r}",
        )
        require(
            all(exact_equal(offset % word, 0) for offset in offsets),
            f"matrix scan tables misaligned: {offsets!r}",
        )
        require(
            all(first < second for first, second in zip(offsets, offsets[1:])),
            f"matrix scan tables not in offset order: {offsets!r}",
        )
        extents = [
            (offset, offset + word * (table["entries"] + 1))
            for offset, table in zip(offsets, scan)
        ]
        require(
            all(left[1] <= right[0] for left, right in zip(extents, extents[1:])),
            f"matrix scan tables overlap: {extents!r}",
        )
        return
    require(extras == "canary", f"unknown scan extras mode: {extras!r}")
    remaining = list(scan)
    for key in scan_baseline:
        # table_signature's exact multiset equality (which runs first, with the
        # full baseline inside wanted) guarantees every baseline key is present,
        # so next() always finds its row by construction.
        table = next(
            table
            for table in remaining
            if (tuple(table["version"]), table["entries"]) == key
        )
        remaining.remove(table)
        exact_scan_baseline_row(table, key)
    for table in remaining:
        exact_scan_extra_row(table)


def entry_skips(evidence):
    """The table entries no probe could attach to.

    `evidence.skipped` mixes two granularities the schema documents together:
    entry-level losses, whose `name` is the PKCS#11 function that was lost, and
    object/process-level losses, whose `name` is the bounded category
    `discovery subject`.
    Only the first kind is an oracle a lane can state exactly — the second kind
    depends on what else the scan walked, which for a `--cgroup` lane is every
    process in that cgroup.
    The one exception is the gated null of an unlinked table's null slot: its
    subject is `unknown`, not a function, but the loss is still
    entry-granularity and the pair is fully specified, so a lane states it
    here exactly like any entry skip.
    """
    return [
        item
        for item in evidence["skipped"]
        if item["name"].startswith("C_") or item == UNKNOWN_NULL_SKIP
    ]


def bounded_skip(item):
    require(
        isinstance(item, dict) and set(item) == {"name", "reason"},
        f"invalid capture skip: {item!r}",
    )
    require(
        isinstance(item["name"], str) and isinstance(item["reason"], str),
        f"invalid capture skip: {item!r}",
    )
    entry = item["name"].startswith("C_")
    gated_null = item == UNKNOWN_NULL_SKIP
    run_tree = item["name"] == RUN_TREE_SUBJECT
    learned = item["name"] == LEARNED_SKIP_SUBJECT
    handoff = item["name"] in HANDOFF_SUBJECTS
    coverage_retired = item["name"] == COVERAGE_RETIRED_SUBJECT
    pause_arm_failed = item["name"] == PAUSE_SKIP_SUBJECT
    member_stop_unavailable = item["name"] == MEMBER_STOP_SKIP_SUBJECT
    metrics_scope = item["name"] == METRICS_SKIP_SUBJECT
    require(
        entry or gated_null or run_tree or learned or handoff or coverage_retired
        or pause_arm_failed or member_stop_unavailable or metrics_scope
        or item["name"] == DISCOVERY_SUBJECT,
        f"unbounded capture skip subject: {item}",
    )
    if entry or gated_null:
        allowed = ENTRY_REASONS
    elif run_tree:
        allowed = RUN_TREE_REASONS
    elif learned:
        allowed = LEARNED_SKIP_REASONS
    elif metrics_scope:
        allowed = METRICS_SKIP_REASONS
    elif coverage_retired:
        allowed = COVERAGE_RETIRED_REASONS
    elif pause_arm_failed:
        allowed = PAUSE_ARM_FAILED_REASONS
    elif member_stop_unavailable:
        allowed = MEMBER_STOP_UNAVAILABLE_REASONS
    elif handoff:
        allowed = HANDOFF_REASONS_BY_SUBJECT[item["name"]]
    else:
        allowed = DISCOVERY_REASONS
    require(item["reason"] in allowed, f"unbounded capture skip reason: {item}")
    return entry or gated_null


def discovery_skips(evidence):
    """Object/process/scope losses after capture-output subject bounding."""
    for item in evidence["skipped"]:
        bounded_skip(item)
    return [item for item in evidence["skipped"] if item["name"] == DISCOVERY_SUBJECT]


def exact_canary_discovery_skips(evidence):
    """Property-based discovery-skip contract for canary lanes.

    Returns the validated skip count for exact_common to pin. Every
    discovery skip must be the one categorical public item, and every lane
    carries none, optionally plus one retained internal loss. Owned lanes
    no longer publish an initial-set skip (ee51d14): the owned run's
    initial-set timing gap is stated once, by `loader_discovery`
    (`initial_set_capture.none`), which `validate_canary` pins exactly.

    Why a bound and not an exact count: the P-2 maps bracket refuses an
    acquisition whose mappings changed mid-read and records it, and the
    engine deliberately retains that record even when a later scan succeeds
    and attaches (scan_gap_this_capture_attached tombstones only not-mapped
    and file-backed-data losses). The render layer then flattens the refusal
    to the categorical item above, so no exact count can name its cause.
    The canary workload mmaps/munmaps while running, so the refusal fires
    intermittently in any lane.

    Why the bound is still strong: any categorical item is a retained
    internal loss published through the same
    finite category — most often a bracket refusal, but whole-outcome scan
    losses and failed owned-prearm records flatten identically. That stays
    safe here: whole-outcome losses clear the scanned modules and
    Unavailable poisons scan_unavailable, so a lane carrying one cannot pass
    the exact shape, tables, sources and corroboration this validator
    demands (or the manifest-only sources that exclude scan data entirely).
    What the bound accepts alongside fully proven claims is therefore honest
    loss record — refused or unavailable data contributed nothing to the
    lane's claims. Which module refused is not a capture-document property
    by design (the public record must not name paths) and is proven by the
    workspace suite instead: the scan.rs bracket fixtures assert the
    refusing subject, and the engine.rs tests assert the refusal survives
    pinning and retention. A third skip, or any non-categorical item, is a
    new phenomenon and fails closed.

    Retired version skip (owner-approved 2026-09-27): the F-14
    future-minor disclosure is gone with the scanner emission it
    mirrored — the scan walks every 2.x/3.x word it sees as its known
    prefix and emits no version skip at all. An observed
    `{discovery subject, unsupported ...}` item is therefore a
    resurrected emission, refused by the categorical rule above; the
    reason string stays in DISCOVERY_REASONS only so old captures
    still validate.
    """
    skips = discovery_skips(evidence)
    for item in skips:
        require(
            item == CANARY_DISCOVERY_SKIP,
            f"non-categorical canary discovery skip: {item}",
        )
    require(
        len(skips) in (0, 1),
        f"canary discovery skips: want none or one retained refusal, got {skips}",
    )
    return len(skips)


# The closed loader/pause namespace. PID/TID and task sets are permitted only
# in the pre-existing ordinary call-event trace fields the allowlist already
# names (docs/privacy/allowlist-v1.md), never in a capture document.
IDENTITY_PREFIXES = ("pause", "loader", "child", "attach_gap")
IDENTITY_SUFFIXES = ("_pid", "_tid", "_tids", "_tasks", "_task_set")
PUBLISHED_LOADER_PAUSE_FIELDS = {
    "attach_gap_ms",
    "pause",
    "loader_discovery",
    "child_still_running",
    # SYSPLAN residual F-15: the run lane's own child, handed back alive.
    # The operator started this process; naming it leaks no target identity
    # they could not already see. `exact_terminal_verdict` pins it to the
    # run lane and to `child_still_running`.
    "handoff_child_pid",
    *PAUSE_COUNTERS,
    "pause_engine_incomplete_retirements",
    # The refused-pause annotation: why required protection did not hold.
    "pause_refused",
}


def unpublished_identity_keys(mapping, published=()):
    """Keys this object publishes from the closed loader/pause namespace."""
    return sorted(
        name
        for name in mapping
        if name not in published
        and (name.startswith(IDENTITY_PREFIXES) or name.endswith(IDENTITY_SUFFIXES))
    )


def nested_unpublished_identity_keys(value, path="discovery"):
    found = []
    if isinstance(value, dict):
        for name, nested in value.items():
            nested_path = f"{path}.{name}"
            if name.startswith(IDENTITY_PREFIXES) or name.endswith(IDENTITY_SUFFIXES):
                found.append(nested_path)
            found.extend(nested_unpublished_identity_keys(nested, nested_path))
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            found.extend(nested_unpublished_identity_keys(nested, f"{path}[{index}]"))
    return found


def exact_loader_discovery(evidence):
    """`evidence.loader_discovery` is closed, finite, and count-only.

    The exact key sets are the whole check: an injected identity — a raw
    PID/TID/task set, a loader/libc path, digest or build ID, an address,
    pointer, cookie, context id, delta, absent-state sentinel, signal record,
    interface-name bytes, marker, or an observer-owned map value — can only
    arrive as an extra key or a non-count value, and both are refused here
    rather than pattern-matched out of a string.

    The cardinalities are the second half: the three classification groups are
    one partition of the same exact bound-context set, not three independent
    tallies, so a count with no context behind it is refused too.
    """
    aggregate = evidence["loader_discovery"]
    require(isinstance(aggregate, dict), f"loader_discovery is not an object: {aggregate!r}")
    require(
        set(aggregate) == set(LOADER_DISCOVERY_GROUPS) | set(LOADER_DISCOVERY_COUNTERS)
        or set(aggregate)
        == set(LOADER_DISCOVERY_GROUPS)
        | set(LOADER_DISCOVERY_COUNTERS)
        | set(LOADER_DISCOVERY_OPTIONAL_COUNTERS),
        f"loader_discovery key set: {sorted(aggregate)}",
    )
    for group, keys in LOADER_DISCOVERY_GROUPS.items():
        value = aggregate[group]
        require(isinstance(value, dict), f"loader_discovery.{group} is not an object: {value!r}")
        # The key *set* is the freeze. JSON objects carry no order the
        # renderer can promise: `serde_json` is built without `preserve_order`,
        # so a real artifact's keys arrive sorted, not in declaration order.
        # Set equality still refuses both a missing key and an added one, which
        # is the whole point of the closed aggregate.
        require(
            set(value) == set(keys),
            f"loader_discovery.{group} key set: {sorted(value)}",
        )
        for key in keys:
            require(u64(value[key]), f"loader_discovery.{group}.{key}: {value[key]!r}")
    for counter in LOADER_DISCOVERY_COUNTERS:
        require(u64(aggregate[counter]), f"loader_discovery.{counter}: {aggregate[counter]!r}")
    for counter in LOADER_DISCOVERY_OPTIONAL_COUNTERS:
        if counter in aggregate:
            require(u64(aggregate[counter]), f"loader_discovery.{counter}: {aggregate[counter]!r}")
    require(
        aggregate.get("benign_hits", 0) <= aggregate["hits"],
        f"loader_discovery benign_hits above hits: {aggregate.get('benign_hits', 0)} > {aggregate['hits']}",
    )
    # Every exact bound context is counted once as a strategy and once in
    # exactly one timing group, and an initial-set context additionally states
    # its capture outcome. `hits` and `state_read_failures` are BPF counters
    # over records, not contexts, and are deliberately unconstrained here;
    # `benign_hits` is a userspace classification over the same records,
    # bounded above by `hits` only.
    strategies = sum(aggregate["strategies"].values())
    dlopen = sum(aggregate["dlopen_timing"].values())
    initial_set = sum(aggregate["initial_set_timing"].values())
    captures = sum(aggregate["initial_set_capture"].values())
    require(
        exact_equal(strategies, dlopen + initial_set),
        f"loader_discovery counts {strategies} strategies for {dlopen + initial_set} timed contexts",
    )
    require(
        exact_equal(captures, initial_set),
        f"loader_discovery states {captures} initial-set captures for {initial_set} contexts",
    )
    # An owned run owns exactly one child, so it arms at most one pre-exec
    # initial-set context; no other capture arms one at all.
    require(initial_set <= 1, f"more than one initial-set context: {initial_set}")


def exact_live_discovery_evidence(evidence, *, run=False):
    """The exact fields slice 1b-2 publishes (design §5.5, §5.6, §9.1–§9.2)."""
    missing = [
        name
        for name in (
            "attach_gap_ms",
            "pause",
            *PAUSE_COUNTERS,
            *DISCOVERY_LOSS_COUNTERS,
            "loader_discovery",
        )
        if name not in evidence
    ]
    require(not missing, f"missing live discovery evidence: {missing}")
    # The loader/pause namespace is closed at the evidence level too.
    intruders = unpublished_identity_keys(evidence, PUBLISHED_LOADER_PAUSE_FIELDS)
    require(not intruders, f"unpublished loader/pause evidence: {intruders}")
    gap = evidence["attach_gap_ms"]
    require(gap is None or u64(gap), f"attach_gap_ms: {gap!r}")
    require(evidence["pause"] in PAUSE_VALUES, f"pause: {evidence['pause']!r}")
    for counter in PAUSE_COUNTERS:
        require(u64(evidence[counter]), f"{counter}: {evidence[counter]!r}")
    attempts, confirmed, partial, unavailable = (
        evidence[name] for name in PAUSE_COUNTERS
    )
    require(
        exact_equal(confirmed + partial + unavailable, attempts),
        f"pause counters do not add up: {attempts} != {confirmed} + {partial} + {unavailable}",
    )
    retirements = evidence["pause_engine_incomplete_retirements"]
    require(u64(retirements), f"pause_engine_incomplete_retirements: {retirements!r}")
    require(
        retirements <= partial,
        f"retirements are counted partials: {retirements} > {partial}",
    )
    # The published value is exactly the lattice, never an independent label.
    wanted = (
        "none"
        if exact_equal(attempts, 0)
        else "partial"
        if (partial or unavailable)
        else "sigstop"
    )
    require(exact_equal(evidence["pause"], wanted), f"pause: want {wanted}, got {evidence['pause']}")
    for counter in DISCOVERY_LOSS_COUNTERS:
        require(u64(evidence[counter]), f"{counter}: {evidence[counter]!r}")
    if run:
        require(
            isinstance(evidence.get("child_still_running"), bool),
            f"run evidence must state child_still_running: {evidence.get('child_still_running')!r}",
        )
        require(
            u64(evidence.get("run_tree_handed_back")),
            f"run evidence must state run_tree_handed_back: {evidence.get('run_tree_handed_back')!r}",
        )
    else:
        require(
            "child_still_running" not in evidence,
            "child_still_running is a run-only field",
        )
        require(
            "run_tree_handed_back" not in evidence,
            "run_tree_handed_back is a run-only field",
        )
    exact_loader_discovery(evidence)


def exact_module_ownership(document):
    """`module`, `module_ambiguous`, `module_unresolved` are exclusive.

    Exactly one of nonnull/false/false, null/true/false, or null/false/true.
    `null,false,false` is a cell with no stated reason for its missing owner
    and is refused; an explicitly unowned cell is null/false/true and forces
    PARTIAL, and it is never relabelled as two-module ambiguity.

    The unowned reason is that one finite boolean and nothing else: the row
    publishes no reason string, process identity, path, cookie, or internal
    owner key beside it, in the row or in its module reference.
    """
    # Full form, like every entry: e16 campaign documents are real
    # observer output (product-schema-valid); reduced fixtures were
    # completed, never relaxed (fix5 ruling).
    require_typed_entry(document)
    unresolved_seen = False
    for item in document["functions"]:
        require(
            {"module", "module_ambiguous", "module_unresolved"} <= set(item),
            f"function row states no owner relation: {item}",
        )
        intruders = unpublished_identity_keys(item)
        require(not intruders, f"unpublished owner identity on a function row: {intruders}")
        if isinstance(item["module"], dict):
            intruders = unpublished_identity_keys(item["module"])
            require(not intruders, f"unpublished owner identity on a module ref: {intruders}")
        owner, ambiguous, unresolved = (
            item["module"],
            item["module_ambiguous"],
            item["module_unresolved"],
        )
        require(isinstance(ambiguous, bool), f"module_ambiguous is not a boolean: {item}")
        require(isinstance(unresolved, bool), f"module_unresolved is not a boolean: {item}")
        require(
            (owner is not None, ambiguous, unresolved)
            in {(True, False, False), (False, True, False), (False, False, True)},
            f"module ownership relation: {item}",
        )
        unresolved_seen = unresolved_seen or unresolved
    if unresolved_seen:
        require(
            document["evidence"]["completeness"] == "PARTIAL",
            "an unresolved slot owner must force PARTIAL",
        )


def exact_active_to_empty(document):
    """A capture whose target exited the ordinary way keeps its history.

    Modules, table entries, surfaces and skips, allocated slots, successful
    endpoints, aggregate calls, and the exact function-module references are
    capture-lifetime facts. The exit itself is neither a discovery loss nor a
    state reconciliation, and every counted call still names a declared owner.
    """
    require_typed_entry(document)
    evidence = document["evidence"]
    require(evidence["discovery"], "history lost: no module survived the exit")
    require(document["capture"]["modules"], "history lost: capture.modules is empty")
    require(evidence["surfaces"], "history lost: no surface survived the exit")
    for name in ("table_entries", "slots", "attached_probes"):
        require(u64(evidence[name], positive=True), f"history lost: {name} is {evidence[name]!r}")
    # U-14: active_slots is the plan's current active set, not
    # capture-lifetime history. A scan-only target's ordinary exit retires
    # every slot its unpinned object held, so 0 is the expected value here,
    # not a loss — exact_active_slots_bound only pins that it can never
    # exceed the allocated `slots` above, checked here too (not just in
    # exact_evidence_keys) so a real renderer document that only ever
    # reaches this function still gets the bound.
    exact_active_slots_bound(evidence)
    for counter in DISCOVERY_LOSS_COUNTERS:
        require(exact_equal(evidence[counter], 0), f"an ordinary exit is not a {counter}")
    require(
        exact_equal(evidence["state_reconciliations"], 0),
        "an ordinary exit is not a state reconciliation",
    )
    exact_module_ownership(document)
    declared = {(tuple(module["dev"]), module["ino"]) for module in evidence["discovery"]}
    for item in document["functions"]:
        owner = item["module"]
        if owner is not None:
            require(
                (tuple(owner["dev"]), owner["ino"]) in declared,
                f"undeclared slot owner: {owner}",
            )


def exact_common(
    evidence, *, aliases, skipped, in_flight, discovery_skipped=0, run=False
):
    # U-14: active_slots is bounded here too, so every terminal_capture_is_clean
    # caller (which reaches exact_common but never exact_evidence_keys) gets it.
    exact_active_slots_bound(evidence)
    require(evidence["attach_failures"] == [], evidence["attach_failures"])
    require(exact_equal(evidence["aliased"], aliases), f"unexpected aliases: {evidence['aliased']}")
    require(
        exact_equal(entry_skips(evidence), skipped),
        f"unexpected entry skips: {entry_skips(evidence)}",
    )
    require(
        exact_equal(len(discovery_skips(evidence)), discovery_skipped),
        f"discovery skips: want {discovery_skipped}, got {discovery_skips(evidence)}",
    )
    require(
        u64(evidence["in_flight_at_end"]),
        f"invalid in_flight_at_end: {evidence['in_flight_at_end']!r}",
    )
    require(exact_equal(evidence["in_flight_at_end"], in_flight), evidence["in_flight_at_end"])
    require(evidence["templates_truncated"] is False, "templates were truncated")
    require(evidence["provider_changed"] is False, "a pinned provider object changed during capture")
    # Discovery is the claim the whole document rests on: a lane that attached
    # probes must name what it attached them into, and how it was authorized.
    require(evidence["authority"] == "hash-pinned", f"unexpected authority: {evidence['authority']}")
    exact_live_discovery_evidence(evidence, run=run)
    intruders = nested_unpublished_identity_keys(evidence["discovery"])
    require(not intruders, f"unpublished nested discovery identity: {intruders}")
    require(evidence["discovery"], "evidence.discovery is empty: nothing was discovered")
    exact_manifest_object_fallbacks(evidence)
    for module in evidence["discovery"]:
        exact_module_row_identity(module)
        exact_sources(module)
        for object_ in module["objects"]:
            exact_full_identity(object_)
            exact_sources(object_)
    require(evidence["modules_skipped"] == [], f"modules refused: {evidence['modules_skipped']}")
    require(evidence["scan_unavailable"] is None, evidence["scan_unavailable"])
    # A clean lane is COMPLETE only behind a proven stop-gate drain.
    require(
        evidence["completeness"] == expected_terminal_completeness(evidence),
        evidence["completeness"],
    )


# The four counters the schema documents as informational, and therefore
# permits nonzero in an otherwise complete document. A lane that attaches mid
# execution legitimately reports orphan operations and unmatched closes, and a
# lane observing many short-lived processes legitimately falls back from pidfd
# identity to /proc start-time identity.
INFORMATIONAL_COUNTERS = frozenset(
    {
        "process_tracking_fallbacks",
        "orphan_ops",
        "unmatched_closes",
        "shape_decode_failures",
    }
)


def terminal_capture_is_clean(evidence, *, uncorroborated=0):
    """Normal terminal evidence for a lane with its own call oracle.

    A detached perf link does not wait for BPF callbacks already running on
    another CPU; only the stop gate's proven quiescence proves the terminal
    drain (owner ruling B), and only then is a clean document COMPLETE.
    "Clean" therefore means no attach failure, alias, skip, or in-flight
    call, and every *concrete* gap counter zero, whichever way the drain
    settled. The documented informational counters
    are not gaps and are not constrained here; a lane that can prove an exact
    value for them should assert it directly with exact_counters.

    `uncorroborated` is the one gap a lane may legitimately expect: a lane whose
    target does not map the provider until *after* the observer has attached
    (a forked child, a cold-start pod, a stopped process released by SIGCONT)
    gives the scan nothing to corroborate its manifest against. The value is
    still exact — a lane must say how many manifests stand alone, and one that
    expected corroboration and did not get it still fails.
    """
    exact_common(evidence, aliases=[], skipped=[], in_flight=0)
    for name in COUNTERS:
        if name in INFORMATIONAL_COUNTERS:
            continue
        wanted = uncorroborated if name == "discovery_uncorroborated" else 0
        require(exact_equal(evidence[name], wanted), f"{name}: want {wanted}, got {evidence[name]}")


# The pinned 104-name catalog: every walkable table layout is a prefix of it.
MAX_FUNCTION_ORDINALS = 104
FUNCTION_TARGET_KEYS = {"object", "file_offset"}
FUNCTION_ORDINAL_KEYS = {"table_file_offset", "ordinal"}


def exact_function_target(item):
    """Review answer (c): every row names its exact target and ordinals.

    `target` is `{object, file_offset}`, `object` the pinned `{dev, ino,
    sha256}` (null only when no pin identity was recorded); `ordinals` is the
    sorted, duplicate-free list of `{table_file_offset, ordinal}` positions
    reaching the target. A position is never a name: an unnamed row stays
    `["unknown"]`, whatever its ordinals.
    """
    require({"target", "ordinals"} <= set(item), f"function row has no target: {item}")
    target = item["target"]
    exact_keys(target, FUNCTION_TARGET_KEYS, "function target")
    require(u64(target["file_offset"]), f"invalid target file_offset: {item}")
    if target["object"] is not None:
        exact_keys(target["object"], {"dev", "ino", "sha256"}, "function target object")
        exact_identity(target["object"])
    ordinals = item["ordinals"]
    require(isinstance(ordinals, list), f"invalid ordinals: {item}")
    keys = []
    for ordinal in ordinals:
        exact_keys(ordinal, FUNCTION_ORDINAL_KEYS, "function ordinal")
        require(
            ordinal["table_file_offset"] is None or u64(ordinal["table_file_offset"]),
            f"invalid ordinal table_file_offset: {item}",
        )
        require(
            isinstance(ordinal["ordinal"], int)
            and not isinstance(ordinal["ordinal"], bool)
            and 0 <= ordinal["ordinal"] < MAX_FUNCTION_ORDINALS,
            f"invalid ordinal: {item}",
        )
        keys.append((
            -1 if ordinal["table_file_offset"] is None else ordinal["table_file_offset"],
            ordinal["ordinal"],
        ))
    require(keys == sorted(set(keys)), f"ordinals are not sorted and unique: {item}")


# V3-additive `functions[].unnamed_reasons` (observed-profile-v3): the
# sorted, deduplicated reasons a row's names stayed ["unknown"], from a
# closed vocabulary. Presence-conditional: v2 documents predate the key
# (bare unknowns are legal there, and the key arrived within v3 with no
# new revision to gate on), so absence is always accepted and only a
# present key is validated.
UNNAMED_REASON_TOKENS = ("heuristic_table", "selection_without_standard_proof")


def exact_unnamed_reasons(item):
    """A present `unnamed_reasons` sits only on ["unknown"] rows: nonempty,
    closed-vocabulary, sorted and unique. Absent (never null) elsewhere."""
    reasons = item.get("unnamed_reasons")
    if reasons is None:
        require("unnamed_reasons" not in item, f"unnamed_reasons is null: {item}")
        return
    require(item["names"] == ["unknown"], f"named row carries unnamed_reasons: {item}")
    require(isinstance(reasons, list) and reasons, f"unnamed_reasons is empty: {item}")
    require(
        all(isinstance(reason, str) and reason in UNNAMED_REASON_TOKENS for reason in reasons),
        f"unnamed_reasons outside the closed vocabulary: {item}",
    )
    require(reasons == sorted(set(reasons)), f"unnamed_reasons not sorted and unique: {item}")


def exact_capture_modules(document):
    """`capture.modules[]` — v2's replacement for the singular `capture.module`.

    A lane that attached probes observed at least one module, and every entry
    must carry the identity the probes were authorized against, never just a
    pathname (which for a scanned module is the target's, not the observer's).
    """
    require_typed_entry(document)
    exact_capture_scope(document)
    exact_manifest_object_fallbacks(document["evidence"])
    exact_module_ownership(document)
    modules = document["capture"]["modules"]
    require(modules, "capture.modules is empty: the document names no provider")
    for index, module in enumerate(modules):
        require(module["path"], f"module without a path: {module}")
        # `sha256` is null for an object nothing pinned — otherwise never
        # in a lane that attached probes, so the guard keeps that a stated
        # rejection rather than a TypeError traceback. The one exception is
        # a learned note's minimal row, covered by the named gap its
        # discovery row carries (positional: the agreement check below
        # pins the two lists to the same order).
        rows = document["evidence"]["discovery"]
        exact_module_row_identity(module, rows[index] if index < len(rows) else None)
    require(
        exact_equal(modules, [
            {key: module[key] for key in ("path", "dev", "ino", "sha256", "build_id")}
            for module in document["evidence"]["discovery"]
        ]),
        "capture.modules[] and evidence.discovery[] disagree about what was observed",
    )
    # Every count is attributed to a module the document names, or to nobody at
    # all with the reason stated. An identity that matches no declared module
    # would make the attribution unverifiable, which is the point of publishing it.
    identities = [{key: module[key] for key in ("dev", "ino", "sha256")} for module in modules]
    discovery_by_identity = {
        (tuple(module["dev"]), module["ino"], module["sha256"]): module
        for module in document["evidence"]["discovery"]
    }
    ineligible = False
    for item in document["functions"]:
        exact_function_target(item)
        names = item["names"]
        require(isinstance(names, list) and names, f"function without names: {item}")
        require(
            isinstance(item["aliased"], bool) and exact_equal(item["aliased"], len(names) > 1),
            f"function alias flag disagrees with names: {item}",
        )
        exact_unnamed_reasons(item)
        owner, ambiguous = item["module"], item["module_ambiguous"]
        if owner is None:
            # Two stated reasons exist, and `exact_module_ownership` above has
            # already refused every shape that states both or neither: two
            # modules claim the slot, or the allocated cell has no accepted
            # sole owner at all. Neither is ever guessed into an attribution.
            require(
                ambiguous is True or item["module_unresolved"] is True,
                f"unattributed function without a reason: {item}",
            )
            ineligible = True
            continue
        require(ambiguous is False, f"attributed function marked ambiguous: {item}")
        require(owner in identities, f"function attributed to an undeclared module: {item}")
        identity = (tuple(owner["dev"]), owner["ino"], owner["sha256"])
        ineligible |= not semantic_join_eligible(
            item,
            discovery_by_identity[identity],
            has_manifest_object_fallback=bool(
                document["evidence"]["manifest_object_fallbacks"]
            ),
        )
    if ineligible:
        require(
            document["evidence"]["completeness"] == "PARTIAL",
            "semantically ineligible functions cannot be COMPLETE",
        )


# Owner decision G-03 (081cec8): an already-attached module whose growth does
# not fit keeps its attached endpoints and stays in `modules_skipped` with a
# reason starting `admitted module needs`, forcing PARTIAL. A whole-module
# refusal (`module needs` without `admitted`) is never that record.
ADMITTED_GROWTH_PREFIX = "admitted module needs "

# src/render/verdict/library_gaps.rs: beside the record of a cut-down module,
# the row that says how many of its functions have no hook.
UNHOOKED_RECORD_RE = re.compile(
    r"calls may be missing: (?:1 function of it|[1-9]\d* of its functions) "
    r"could not be hooked"
)


def without_unhooked_rows(skips, path):
    """`skips` less the unhooked-functions row of `path`, at most one."""
    rows = [
        skip for skip in skips
        if path is not None
        and isinstance(skip, dict)
        and set(skip) == {"name", "reason"}
        and exact_equal(skip["name"], path)
        and isinstance(skip["reason"], str)
        and UNHOOKED_RECORD_RE.fullmatch(skip["reason"])
    ]
    require(len(rows) <= 1, f"more than one unhooked-functions row: {rows!r}")
    return [skip for skip in skips if skip not in rows]


# Live caller outside this file: scripts/matrix/verify-proxy-stack.sh's nested
# exports lane calls this with growth_path=None (no growth record allowed).
def exact_admitted_growth_skips(evidence, growth_path=None):
    """`modules_skipped` holds only G-03 growth records for `growth_path`.

    With `growth_path` None no record is allowed. The unhooked-functions row
    of `growth_path` may stand beside them. A record or that row makes the
    document PARTIAL. Returns how many records there were (0 or 1).
    """
    skips = evidence["modules_skipped"]
    require(isinstance(skips, list), f"invalid modules_skipped: {skips!r}")
    records = without_unhooked_rows(skips, growth_path)
    for skip in records:
        require(
            growth_path is not None
            and isinstance(skip, dict)
            and exact_equal(skip.get("name"), growth_path)
            and isinstance(skip.get("reason"), str)
            and skip["reason"].startswith(ADMITTED_GROWTH_PREFIX),
            f"modules_skipped allows only an admitted-growth record for {growth_path!r}: {skip!r}",
        )
    require(len(records) <= 1, f"more than one admitted-growth record: {records!r}")
    if skips:
        require(
            evidence["completeness"] == "PARTIAL",
            f"an admitted-growth record forces PARTIAL: {evidence['completeness']!r}",
        )
    return len(records)


PREFIX_RECORD_RE = re.compile(r"^(\d+) of (\d+) template tables attached")


def proxy_prefix_reason(tables, total=PROXY_TABLES):
    """The canonical prefix record for N leading tables of M decoded."""
    return (
        f"{tables} of {total} template tables attached; "
        "calls through the others are not counted"
    )


def exact_prefix_skips(evidence, prefix_path=None):
    """`modules_skipped` holds exactly the heuristic-prefix record for `prefix_path`.

    With `prefix_path` None no record is allowed. The record names how many
    leading template tables attached out of how many decoded (N of M); a
    record makes the document PARTIAL. The unhooked-functions row of
    `prefix_path` may stand beside it. Anything else — a whole-module
    refusal, an admitted-growth record, a record for another module — fails:
    a non-closure refusal or omission fails the lane (I2). Returns (N, M).
    """
    skips = evidence["modules_skipped"]
    require(isinstance(skips, list), f"invalid modules_skipped: {skips!r}")
    if prefix_path is None:
        require(skips == [], f"prefix records allowed none: {skips!r}")
        return None
    records = without_unhooked_rows(skips, prefix_path)
    require(len(records) == 1, f"exactly one prefix record: {skips!r}")
    skip = records[0]
    require(
        isinstance(skip, dict)
        and exact_equal(skip.get("name"), prefix_path)
        and isinstance(skip.get("reason"), str),
        f"modules_skipped allows only the prefix record for {prefix_path!r}: {skip!r}",
    )
    match = PREFIX_RECORD_RE.match(skip["reason"])
    require(match is not None, f"not a prefix record: {skip['reason']!r}")
    tables, total = int(match.group(1)), int(match.group(2))
    require(0 < tables < total, f"prefix record names no leading tables: {skip['reason']!r}")
    require(
        evidence["completeness"] == "PARTIAL",
        f"a prefix record forces PARTIAL: {evidence['completeness']!r}",
    )
    return (tables, total)


def validate_proxy_capacity_fallback(document, module_path=None):
    """The exact p11-kit-prefix/SoftHSM2-attached live shape.

    This is the p11-kit proxy lane's *expected* outcome, not a fallback.
    The installed libp11-kit maps M static 3.x closure templates into the
    scanned image — one of ADMITTED_PROXY_TABLE_SHAPES, e.g. 3.2/104-entry
    (6836 distinct targets over 67 templates) on the lane hosts. The
    late-start closure takes the reserve-capped heuristic prefix: the
    leading N tables attach (N*(entries-2)+2 distinct targets, the 2
    family targets shared — 1430 at 3.2/104) and the other M-N spill as
    `discovery_uncorroborated_candidates` — spill is evidence, never slots
    — so the proxy module carries exactly one prefix record ("N of M
    template tables attached"): SoftHSM2 attaches in full first (68 slots),
    then the prefix (1430 slots at 3.2/104, 1498 total), every prefix slot scan-only
    `unknown` (1.3 mislabel guard). (N, M) parse from the capture's own
    record; the installed build's shape is pinned only by the self-test
    fixture. `module_path`, when the caller controls it, pins the
    directly-attached SoftHSM2 module by the exact path the lane configured
    rather than by a substring.
    """
    require_typed_entry(document)
    exact_metrics_schema(document)
    exact_capture_modules(document)

    evidence = document["evidence"]
    exact_counters(evidence)
    require(evidence["attach_failures"] == [], evidence["attach_failures"])
    require(evidence["aliased"] == [], evidence["aliased"])
    require(exact_equal(evidence["in_flight_at_end"], 0), evidence["in_flight_at_end"])
    require(evidence["templates_truncated"] is False, "templates were truncated")
    require(evidence["provider_changed"] is False, "a pinned provider object changed")
    require(evidence["authority"] == "hash-pinned", evidence["authority"])
    require(evidence["scan_unavailable"] is None, evidence["scan_unavailable"])
    # DR-RETRO-C6-2: completeness is the product's own sealed verdict, never
    # a literal. COMPLETE is accepted exactly when the product may claim it
    # (a clean document behind a proven stop-gate drain, never a truncated
    # trace); `exact_metrics_schema` has already recomputed the classes.
    require(
        evidence["completeness"] == expected_terminal_completeness(evidence),
        f"completeness disagrees with the sealed verdict: {evidence['completeness']!r}",
    )
    # The cause that keeps this lane PARTIAL even behind a proven drain: it
    # is manifest-free, so no slot's semantics are attested (every slot
    # stays unverified), and attribution is always withheld.
    require(
        exact_equal(evidence["semantic_unverified_slots"], evidence["slots"]),
        f"manifest-free proxy lane attested slot semantics: "
        f"{evidence['semantic_unverified_slots']} of {evidence['slots']} unverified",
    )
    # Ambient discovery races (a mapping that exits mid-scan) are recorded
    # but never fail the lane; anything else skipped is a real gap.
    for skip in evidence["skipped"]:
        require(
            skip.get("name") == "discovery subject"
            and skip.get("reason") == "discovery unavailable",
            f"non-ambient skip: {skip!r}",
        )

    modules = document["capture"]["modules"]
    require(len(modules) == 2, [module["path"] for module in modules])
    soft = [m for m in modules if "softhsm" in m["path"].lower()]
    require(len(soft) == 1, [module["path"] for module in modules])
    soft = soft[0]
    proxy = [m for m in modules if m["path"] != soft["path"]]
    require(len(proxy) == 1, [module["path"] for module in modules])
    proxy = proxy[0]
    require("p11-kit" in proxy["path"].lower(), proxy["path"])
    require("p11-kit" not in soft["path"].lower(), soft["path"])
    require(
        module_path is None or exact_equal(soft["path"], module_path),
        f"attached SoftHSM2 module is not the lane's own module: {soft['path']!r}",
    )
    soft_id = {key: soft[key] for key in ("dev", "ino", "sha256")}
    proxy_id = {key: proxy[key] for key in ("dev", "ino", "sha256")}
    # First-plan prefix: the late-start proxy carries exactly its prefix
    # record, nothing else — any non-closure refusal or omission fails (I2).
    # (N, M) below are the record's own counts, the shape authority for
    # every pin that follows.
    prefix_tables, proxy_total = exact_prefix_skips(evidence, prefix_path=proxy["path"])

    discovery = evidence["discovery"]
    require(len(discovery) == 2, [module["path"] for module in discovery])
    by_path = {module["path"]: module for module in discovery}
    require(exact_equal(set(by_path), {soft["path"], proxy["path"]}), by_path)
    for record in discovery:
        require(record["sources"] == ["scan"], record)
        require(record["corroborated"] is False, record)
        require(record["corroboration"] == ["single_source"], record)
        require(exact_equal(record["interfaces"], 0), record)
        require(record["skipped"] == [], record)
        objects = record["objects"]
        require(len(objects) == 1, objects)
        target = objects[0]
        identity = soft_id if exact_equal(record["path"], soft["path"]) else proxy_id
        require(
            exact_equal({key: target[key] for key in identity}, identity),
            f"attached target is not the module object: {target}",
        )
        require(exact_equal(target["path"], record["path"]), target)
    # Task 1.3 provenance: every decoded table carries its version-word file
    # offset and linkage kind. Zero interfaces, but SoftHSM2's own `.dynsym`
    # defines every standard name exactly where its table points (GT-2), so
    # its table is export-linked and its slots are named. p11-kit's closure
    # templates point at per-closure trampolines, never at the three standard
    # names libp11-kit exports, so they contradict their exports, stay
    # heuristic, and their slots stay `unknown`.
    soft_tables = by_path[soft["path"]]["tables"]
    require(len(soft_tables) == 1, soft_tables)
    soft_version = soft_tables[0]["version"]
    require(
        exact_equal(
            {key: soft_tables[0][key] for key in ("entries", "source")},
            {"entries": 68, "source": "scan"},
        )
        and isinstance(soft_version, list)
        and tuple(soft_version) in ADMITTED_SOFTHSM_VERSIONS,
        soft_tables,
    )
    require(soft_tables[0]["linkage"] == "exports", soft_tables)
    require(exact_equal(soft_tables[0]["exports_agreeing"], 68), soft_tables)
    require(u64(soft_tables[0]["file_offset"]), soft_tables)
    proxy_tables = by_path[proxy["path"]]["tables"]
    require(exact_equal(len(proxy_tables), proxy_total), len(proxy_tables))
    offsets = set()
    shape = None
    for index, table in enumerate(proxy_tables):
        version = table["version"]
        require(
            isinstance(version, list)
            and len(version) == 2
            and all(isinstance(value, int) for value in version),
            f"proxy table version is not a [major, minor] pair: {table}",
        )
        key = tuple(version)
        require(key in ADMITTED_PROXY_TABLE_SHAPES, table)
        if shape is None:
            shape = key
        require(exact_equal(key, shape), f"proxy tables mix provider builds: {shape} vs {key}")
        # The leading N tables short-accept their known prefix (the
        # attached prefix); the spilled rest decode their full layout.
        want_entries = (
            SHORT_PREFIX_SLOTS
            if index < prefix_tables
            else ADMITTED_PROXY_TABLE_SHAPES[key]["entries"]
        )
        require(
            exact_equal(table["entries"], want_entries) and table["source"] == "scan",
            table,
        )
        require(table["linkage"] == "heuristic", table)
        require(u64(table["exports_agreeing"]), table)
        require(u64(table["file_offset"]), table)
        offsets.add(table["file_offset"])
    require(exact_equal(len(offsets), proxy_total), "proxy tables share a file offset")
    table_entries = ADMITTED_PROXY_TABLE_SHAPES[shape]["entries"]
    prefix_slots = prefix_tables * (table_entries - 2) + 2
    # Prefix spill: M decoded, N admitted, M-N recorded as candidates.
    require(
        exact_equal(evidence["discovery_uncorroborated_candidates"], proxy_total - prefix_tables),
        evidence["discovery_uncorroborated_candidates"],
    )

    # Decoded occurrences are recorded *before* prefix admission, so the
    # proxy module keeps every entry it decoded; the prefix bounds
    # attachment, not discovery (schema v2 `table_entries`). Both modules must
    # own every surface: an unattributable surface is a gap, not an allowance.
    # The backend decodes its whole table (the walk label follows the
    # installed build's layout: a short accept walks the known prefix);
    # the spilled proxy templates decode their full layout while the N
    # attached leading templates short-accept theirs.
    soft_surfaces = Counter()
    proxy_surfaces = Counter()
    soft_sources = []
    proxy_sources = []
    for surface in evidence["surfaces"]:
        require(surface["acquisition"] == "ok", f"surface acquisition failure: {surface}")
        if surface["source"].startswith(f"{soft['path']} "):
            soft_surfaces[(surface["walk"], surface["functions"])] += 1
            soft_sources.append(surface["source"])
        elif surface["source"].startswith(f"{proxy['path']} "):
            proxy_surfaces[(surface["walk"], surface["functions"])] += 1
            proxy_sources.append(surface["source"])
        else:
            require(False, f"surface belongs to neither module: {surface}")
    # Prefix routing is not enough: each surface must name its module's
    # validated table exactly, or a relabeled row hides in the shape.
    soft_version = tuple(soft_tables[0]["version"])
    require(
        soft_sources == [f"{soft['path']} table {soft_version[0]}.{soft_version[1]}"],
        f"unexpected SoftHSM2 surface sources: {soft_sources!r}",
    )
    require(
        proxy_sources
        and all(
            source == f"{proxy['path']} table {shape[0]}.{shape[1]}"
            for source in proxy_sources
        ),
        f"unexpected proxy surface sources: {proxy_sources!r}",
    )
    require(
        soft_surfaces in (Counter({("full", 68): 1}), Counter({("known_prefix", 68): 1})),
        f"unexpected SoftHSM2 surfaces: {dict(soft_surfaces)}",
    )
    require(
        exact_equal(
            proxy_surfaces,
            Counter(
                {
                    ("full", table_entries): proxy_total - prefix_tables,
                    ("known_prefix", SHORT_PREFIX_SLOTS): prefix_tables,
                }
            ),
        ),
        f"unexpected proxy surfaces: {dict(proxy_surfaces)}",
    )
    # One slot per {object, offset} and two probes per slot. The admitted
    # proxy slots are the distinct targets across the N leading tables of
    # the observed shape (1430 at 3.2/104 with N=14: 14*102+2, ordinals 65/66
    # shared, byte-verified, 0 nulls); a target both providers publish is
    # attached exactly once. The prefix is maximal under the reserve cap:
    # N tables fit outside the reserve with the backend admitted first,
    # N+1 would take it.
    for name, wanted in (
        (
            "table_entries",
            68 + (proxy_total - prefix_tables) * table_entries + prefix_tables * 68,
        ),
        ("slots", 68 + prefix_slots),
        ("attached_probes", 2 * (68 + prefix_slots)),
        ("vendor_interfaces", 0),
        ("interface_list", "absent"),
    ):
        require(exact_equal(evidence[name], wanted), f"{name}: want {wanted!r}, got {evidence[name]!r}")
    # The Detailed ceiling the planner admitted against: the validated
    # host-sized `slot_sizing.effective_slots` when present, else the
    # compiled ceiling. The reserve is a quarter of that ceiling, never
    # under one 3.2 function list (`shared_scope_reserve`, src/plan.rs).
    detailed_ceiling = (
        evidence["slot_sizing"]["effective_slots"]
        if "slot_sizing" in evidence
        else MAX_SLOTS
    )
    reserve = min(max(detailed_ceiling * 25 // 100, 104), detailed_ceiling)
    prefix_ceiling = detailed_ceiling - reserve
    require(
        evidence["slots"] <= detailed_ceiling,
        f"slots exceed the Detailed ceiling: {evidence['slots']} > {detailed_ceiling}",
    )
    require(
        68 + prefix_slots <= prefix_ceiling
        < 68 + (prefix_tables + 1) * (table_entries - 2) + 2,
        f"prefix is not the reserve-capped maximum: N={prefix_tables} M={proxy_total}",
    )

    functions = document["functions"]
    require(exact_equal(len(functions), evidence["slots"]), len(functions))
    attributed = Counter()
    called_soft = 0
    called_proxy = 0
    soft_names = set()
    seen_targets = set()
    for item in functions:
        if item["module"] == soft_id:
            require(
                len(item["names"]) == 1 and item["names"][0].startswith("C_"),
                f"export-linked SoftHSM2 function must be named: {item}",
            )
            soft_names.add(item["names"][0])
        else:
            require(item["names"] == ["unknown"], f"heuristic proxy function must be unnamed: {item}")
        # One slot per {object, offset}: proxy rows are all ["unknown"], so
        # only cross-row target uniqueness keeps a doubled slot from masking
        # a dropped one (targets are well-formed per exact_capture_modules).
        target = json.dumps(item["target"], sort_keys=True, separators=(",", ":"))
        require(target not in seen_targets, f"duplicate proxy function target: {item}")
        seen_targets.add(target)
        require(item["aliased"] is False, item)
        require(item["module_ambiguous"] is False, item)
        require(item["module"] in (soft_id, proxy_id), item)
        attributed["soft" if item["module"] == soft_id else "proxy"] += 1
        require(isinstance(item["calls"], int) and item["calls"] >= 0, item)
        if item["module"] == soft_id:
            called_soft += item["calls"]
        else:
            called_proxy += item["calls"]
    require(
        exact_equal(dict(attributed), {"soft": 68, "proxy": prefix_slots}),
        f"per-module function split: {dict(attributed)}",
    )
    require(len(soft_names) == 68, f"SoftHSM2 names are not 68 distinct: {sorted(soft_names)}")
    # A green lane claims two-provider call coverage (audit F6): one global
    # positive count lets complete loss on either provider pass, so each
    # provider must have handled at least one call.
    require(called_soft > 0, "SoftHSM2 handled no calls: single-provider, not proxy-stack coverage")
    require(called_proxy > 0, "the proxy handled no calls: complete proxy-call loss is not two-provider coverage")


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_canary(path, trace):
    if not trace:
        return load_json(path)
    records = [
        line.removeprefix("EVIDENCE ")
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.startswith("EVIDENCE ")
    ]
    require(len(records) == 1, f"expected one terminal EVIDENCE record, got {len(records)}")
    return json.loads(records[0])


# How discovery saw the provider in a SoftHSM2 lane. The shape is the same for
# all three — SoftHSM2 publishes one 2.40 table in the object's file-backed
# data, so the scan and the helper compute the *same* 68 offsets — but which
# sources described it, and whether anything corroborated the manifest, is part
# of the oracle and never inferred.
CLEAN_DISCOVERY = {
    # The scan alone: no manifest was passed.
    "scan": (["scan"], {}),
    # Both, and they agreed: the manifest's offsets are confirmed by the target's
    # own mapped bytes. Both source surfaces remain visible, while their exact
    # targets count only once.
    "corroborated": (["scan", "manifest"], {}),
    # The manifest alone, because the target has not mapped the provider yet when
    # the observer attaches — a stopped process released by SIGCONT, a pod that
    # scales up from zero. Nothing was there to confirm it, so it is
    # uncorroborated; that is a stated gap, not a failure.
    "manifest-only": (["manifest"], {"discovery_uncorroborated": 1}),
}


def validate_clean_metrics(
    document,
    expected,
    multiplier=1,
    *,
    discovery="scan",
    discovery_skipped=0,
    run=False,
):
    """SoftHSM2 counted exactly, with discovery stated rather than assumed.

    SoftHSM2 defines every standard name in its own `.dynsym`, and its one
    2.40 table points at each of them exactly, so even a scan-only capture
    names its slots through export linkage (GT-2): every lane keeps exact
    per-name counts. A scan table must say so — `exports_agreeing` is all 68
    ordinals and its linkage is never `heuristic` (a live return may still
    outrank `exports`).
    """
    require_typed_entry(document)
    require(discovery in CLEAN_DISCOVERY, f"unknown clean-metrics discovery: {discovery}")
    wanted_sources, allowances = CLEAN_DISCOVERY[discovery]
    require(multiplier >= 1, f"invalid clean-metrics multiplier: {multiplier}")
    exact_metrics_schema(document, run=run)
    evidence = document["evidence"]
    surfaces = (
        LEGACY_SURFACES + LEGACY_SURFACES
        if discovery == "corroborated"
        else LEGACY_SURFACES
    )
    exact_shape(evidence, 68, 68, 136, surfaces, 0, "absent")
    exact_single_table_sources(evidence)
    exact_common(
        evidence,
        aliases=[],
        skipped=[],
        in_flight=0,
        discovery_skipped=discovery_skipped,
        run=run,
    )
    exact_counters(evidence, allowances)
    sources = [module["sources"] for module in evidence["discovery"]]
    require(exact_equal(sources, [wanted_sources]), f"unexpected discovery sources: {sources}")
    corroborated = [module["corroborated"] for module in evidence["discovery"]]
    require(
        exact_equal(corroborated, [discovery == "corroborated"]),
        f"unexpected corroboration: {evidence['discovery']}",
    )
    if discovery == "manifest-only":
        require(
            exact_equal(
                [object_["sources"] for object_ in evidence["discovery"][0]["objects"]],
                [wanted_sources],
            ),
            f"unexpected manifest-only object sources: {evidence['discovery']}",
        )
    exact_capture_modules(document)

    for module in evidence["discovery"]:
        for table in module["tables"]:
            if table["source"] != "scan":
                require(table["exports_agreeing"] is None, f"manifest table compared: {table}")
                continue
            require(
                exact_equal(table["exports_agreeing"], table["entries"]) and exact_equal(table["entries"], 68)
                and table["linkage"] != "heuristic",
                f"SoftHSM2 scan table is not export-corroborated: {table}",
            )

    wanted = {name: calls * multiplier for name, calls in expected.items()}
    require("C_GetFunctionList" not in wanted, "expected-count file must omit bootstrap")
    wanted["C_GetFunctionList"] = multiplier
    actual = Counter()
    for item in document["functions"]:
        calls = item["calls"]
        require(u64(calls), f"invalid call count: {item}")
        names = item["names"]
        require(
            isinstance(names, list)
            and names
            and all(isinstance(name, str) for name in names)
            and len(names) == len(set(names)),
            f"invalid function names: {item}",
        )
        require(item["aliased"] is False, f"clean metrics cannot contain aliases: {item}")
        if calls:
            actual.update({name: calls for name in names})
    require(exact_equal(dict(actual), wanted), f"positive function counts: want {wanted}, got {dict(actual)}")


def validate_lane02_owned_run_metrics(document, expected, pause):
    """Lane 02: one owned child. Its initial-set timing gap is stated once, by
    `loader_discovery`, never also as a discovery-unavailable skip; under a
    confirmed pause both contexts may be pause-protected instead of unproven."""
    require_typed_entry(document)
    require(pause in ("never", "auto", "always"), f"unknown Lane02 pause: {pause!r}")
    validate_clean_metrics(
        document,
        expected,
        discovery="scan",
        run=True,
    )
    evidence = document["evidence"]
    require(evidence["skipped"] == [], f"unexpected Lane02 skips: {evidence['skipped']}")
    require(evidence["child_still_running"] is False, evidence["child_still_running"])
    loader = evidence["loader_discovery"]
    require(exact_equal(loader["state_read_failures"], 0), loader["state_read_failures"])
    require(
        exact_equal(
            loader["strategies"],
            {"debug_state_every_hit": 2, "dlopen_return": 0, "unavailable": 0},
        ),
        f"unexpected Lane02 loader strategies: {loader['strategies']}",
    )
    unproven = {key: 0 for key in LOADER_TIMING_KEYS} | {"unproven": 1}
    protected = {key: 0 for key in LOADER_TIMING_KEYS} | {"pause_protected": 1}
    allowed = (unproven,) if pause == "never" else (unproven, protected)
    require(loader["dlopen_timing"] in allowed, loader["dlopen_timing"])
    require(loader["initial_set_timing"] in allowed, loader["initial_set_timing"])
    capture = (
        {"eligible": 0, "none": 0, "pause_protected": 1}
        if loader["initial_set_timing"] == protected
        else {"eligible": 0, "none": 1, "pause_protected": 0}
    )
    require(exact_equal(loader["initial_set_capture"], capture), loader["initial_set_capture"])
    attempts, confirmed, partial, unavailable = (evidence[name] for name in PAUSE_COUNTERS)
    if pause == "never":
        require(
            exact_equal((evidence["pause"], attempts, confirmed, partial, unavailable), ("none", 0, 0, 0, 0)),
            f"Lane02 never pause tuple: {(evidence['pause'], attempts, confirmed, partial, unavailable)}",
        )
    else:
        require(evidence["pause"] == "sigstop", evidence["pause"])
        require(exact_equal(attempts, confirmed) and confirmed >= 1, (attempts, confirmed))
        require(exact_equal(partial, 0), partial)
        require(exact_equal(unavailable, 0), unavailable)


def validate_shared_layer_metrics(document, expected, multiplier=1, uncertainties=1):
    """Clean metrics plus exactly `uncertainties` bounded shared-overlay records.

    One record per collapsed overlay object: the provider, and, where loader
    discovery pins the dynamic loader from the same image layer, the loader.
    The lane states the exact number; nothing else may be skipped.
    """
    require_typed_entry(document)
    require(uncertainties >= 1, f"invalid shared-overlay uncertainty count: {uncertainties}")
    validate_clean_metrics(
        document,
        expected,
        multiplier,
        discovery_skipped=uncertainties,
    )
    require(
        document["evidence"]["skipped"]
        == [{"name": DISCOVERY_SUBJECT, "reason": SHARED_OVERLAY_UNCERTAINTY}] * uncertainties,
        f"unexpected shared-overlay uncertainty: {document['evidence']['skipped']}",
    )
def validate_lane13_knative_metrics(document, expected):
    """Lane 13: manifest-only clean metrics with nothing collapsed to disclose.

    The manifest names one exact file, so the scan-only overlay heuristic
    publishes no uncertainty for it; any skip at all is a concrete gap.
    """
    require_typed_entry(document)
    require(
        "discovery_uncorroborated" in document["evidence"],
        "lane 13 must state discovery_uncorroborated",
    )
    validate_clean_metrics(
        document,
        expected,
        discovery="manifest-only",
        discovery_skipped=0,
    )
    require(
        document["evidence"]["skipped"] == [],
        f"unexpected discovery skips: {document['evidence']['skipped']}",
    )
    require(
        [module["skipped"] for module in document["evidence"]["discovery"]] == [[]],
        f"lane 13 cannot contain module entry skips: {document['evidence']['discovery']}",
    )


def validate_canary(lane, document, target_bits=64):
    """A canary lane: the version-matrix provider, exact in shape and policy.

    The third element of each row is how discovery saw the provider. The canary
    workload maps it before attach, so both sources describe it (`scanned`).
    Since 1d3837b the initial provider export hooks attach before readiness, so
    a workload released only after attach is still observed live: its bootstrap
    calls trigger the scan, which compares with the manifest mid-capture. The
    live freeze lane therefore measures the scanned row exactly, and
    verify-induced-gaps.sh validates its capture as `feature-unsafe-profile`.
    The `freeze-unsafe-profile` row keeps the manifest-only expectation — still
    a real shape for a target that never calls into the provider during
    capture — under its contracted self-test marker. Neither value is optional:
    a lane that scanned when it should not have, or failed to scan when it
    should have, fails here.
    """
    require_typed_entry(document)
    lanes = {
        "default-safe-profile": ("safe", "profile", "scanned"),
        "default-safe-trace": ("safe", "trace", "scanned"),
        "feature-safe-profile": ("safe", "profile", "scanned"),
        "feature-safe-trace": ("safe", "trace", "scanned"),
        "feature-unsafe-profile": ("unsafe", "profile", "scanned"),
        "feature-unsafe-trace": ("unsafe", "trace", "scanned"),
        "aggregate-only-metrics": ("aggregate", "metrics", "scanned"),
        "owned-default-metrics": ("aggregate", "metrics", "scanned"),
        "owned-feature-metrics": ("aggregate", "metrics", "scanned"),
        "freeze-unsafe-profile": ("unsafe", "profile", "manifest-only"),
        "object-lp64": ("object", "profile", "scanned"),
        "object-ia32": ("object", "profile", "scanned"),
    }
    require(lane in lanes, f"unknown canary lane: {lane}")
    require(target_bits in (32, 64), f"invalid canary target width: {target_bits!r}")
    policy, kind, discovery = lanes[lane]
    if policy == "object":
        require(lane == ("object-ia32" if target_bits == 32 else "object-lp64"),
                "object lane contradicts the selected target ABI")
    owned_metrics = lane in {"owned-default-metrics", "owned-feature-metrics"}
    trace = kind == "trace"
    evidence = document if trace else document["evidence"]
    if kind == "metrics":
        # No schema assert: exact_metrics_schema opens with the identical
        # check, same verdict and same message.
        exact_metrics_schema(document, run=owned_metrics)
    else:
        exact_profile_v3_selection(document, terminal=trace)

    scanned = discovery == "scanned"
    baseline_tables = (
        MATRIX_SCAN_BASELINE_IA32 if target_bits == 32 else MATRIX_SCAN_BASELINE_LP64
    )
    if scanned:
        surfaces, wanted_tables, scan_records = version_canary_scan_shape(
            evidence, target_bits
        )
        baseline_keys = [
            ((major, minor), functions)
            for major, minor, _, functions in baseline_tables
        ]
    else:
        surfaces, wanted_tables, scan_records = (
            VERSION_SURFACES,
            VERSION_TABLES_MANIFEST_ONLY,
            [],
        )
        baseline_keys = []
    exact_matrix_observation(
        evidence,
        matrix_shape(surfaces),
        tables=wanted_tables,
        scan_records=scan_records,
        scan_baseline=baseline_keys,
        word=4 if target_bits == 32 else 8,
        extras="canary" if scanned else None,
    )
    # The discovery-skip bound lives in exact_canary_discovery_skips: none,
    # plus at most one retained internal loss, on every lane. exact_common
    # pins the validated count against the document.
    skips = exact_canary_discovery_skips(evidence)
    exact_common(
        evidence,
        aliases=[],
        skipped=[],
        in_flight=0,
        discovery_skipped=skips,
        run=owned_metrics,
    )
    allowances = dict(
        SAFE_ALLOWANCES if policy == "safe" else UNSAFE_ALLOWANCES if policy == "unsafe" else
        {"orphan_ops": 1, "operation_state_imports": 1} if policy == "object" else {}
    )
    if scanned and target_bits == 64:
        allowances["discovery_conflicts"] = 1
    elif not scanned:
        allowances["discovery_uncorroborated"] = 1
    exact_counters(evidence, allowances)
    # No sources assert: multi-module shapes fail the one-provider assert
    # in version_canary_scan_shape, and single-module flips fail the
    # discovery semantics or the table signature, all before this point.
    outcomes = [module["corroboration"] for module in evidence["discovery"]]
    wanted_outcomes = (
        [["agreed"]]
        if scanned and target_bits == 32
        else [["conflict"]]
        if scanned
        else [["uncorroborated"]]
    )
    require(exact_equal(outcomes, wanted_outcomes), f"unexpected corroboration: {outcomes}")

    privacy = {
        "safe": "allowlisted",
        "unsafe": "unsafe-unvalidated-metadata",
        "aggregate": "aggregate-only",
        "object": "allowlisted",
    }[policy]
    if trace:
        require(exact_equal(evidence["privacy_mode"], privacy), evidence["privacy_mode"])
        # Fused trace-result guard (fix4): the aborted-None check is
        # vacuous alone (the typed boundary refuses every non-None
        # value first), so a split guard would be unkilleable; fusing
        # it with the final_drain agreement keeps every refusal of
        # both (no verdict flips from refuse to accept), killed by a
        # well-typed final_drain mismatch.
        require(
            evidence["capture_aborted"] is None
            and evidence["final_drain"] is evidence["drain_proven"],
            f"trace result mismatch: aborted={evidence['capture_aborted']!r}, "
            f"final_drain={evidence['final_drain']!r}",
        )
        require(evidence["counters_available"] is True, evidence["counters_available"])
    else:
        # No schema assert: metrics documents passed one above and profile
        # documents passed selection, both before this branch.
        require(exact_equal(document["capture"]["mode"], kind), document["capture"])
        require(exact_equal(document["capture"]["privacy_mode"], privacy), document["capture"])
        exact_capture_modules(document)
    if policy == "aggregate":
        calls = sum(item["calls"] for item in document["functions"])
        wanted_calls = 30 if owned_metrics else 28
        require(exact_equal(calls, wanted_calls),
                f"aggregate calls: want {wanted_calls}, got {calls}")
        if owned_metrics:
            require(evidence["child_still_running"] is True,
                    "owned canary requires a live child through terminal collection")
            require(evidence["scheduling"]["phase_mono_ns"]["loop_end_reason"] == "expiry",
                    "owned canary requires duration expiry and a named live-child handoff")
            # exact_evidence binds a positive handoff PID to this true flag;
            # the coordinator also binds it to its retained workload before
            # FINISH and consumes that child's exact normal status-zero wait.
            # The owned run's one initial-set context is stated here, not
            # as a skip (ee51d14): never paused, so it is unproven and its
            # capture is `none`.
            loader = evidence["loader_discovery"]
            unproven = {key: 0 for key in LOADER_TIMING_KEYS} | {"unproven": 1}
            require(exact_equal(loader["initial_set_timing"], unproven),
                    f"owned initial-set timing: {loader['initial_set_timing']}")
            require(
                exact_equal(
                    loader["initial_set_capture"],
                    {"eligible": 0, "none": 1, "pause_protected": 0},
                ),
                f"owned initial-set capture: {loader['initial_set_capture']}",
            )
            require(
                exact_equal(
                    (evidence["pause"], evidence["pause_attempts"],
                     evidence["pause_confirmed"], evidence["pause_partial"],
                     evidence["pause_unavailable"],
                     evidence["pause_engine_incomplete_retirements"]),
                    ("none", 0, 0, 0, 0, 0),
                ),
                "owned metrics requires exact never-pause evidence",
            )
    elif policy == "object":
        validate_object_canary_functions(document)


OBJECT_CANARY_ORDINALS = {
    "C_CreateObject": 20, "C_CopyObject": 21, "C_DestroyObject": 22,
    "C_GetObjectSize": 23, "C_GetAttributeValue": 24, "C_SetAttributeValue": 25,
    "C_FindObjects": 27, "C_EncryptInit": 29, "C_DecryptInit": 33,
    "C_DigestKey": 40, "C_SignInit": 42, "C_SignRecoverInit": 46,
    "C_VerifyInit": 48, "C_VerifyRecoverInit": 52, "C_GenerateKey": 58,
    "C_GenerateKeyPair": 59, "C_WrapKey": 60, "C_UnwrapKey": 61,
    "C_DeriveKey": 62, "C_SetOperationState": 17, "C_MessageEncryptInit": 72,
    "C_MessageDecryptInit": 77, "C_MessageSignInit": 82, "C_MessageVerifyInit": 87,
    "C_VerifySignatureInit": 94,
}

# The return codes the object-canary workload produces, with the registered
# CKR_* names the renderer publishes in functions[].rv_names — the same
# pkcs11-types table the producer reads, fixed here so the ledger pins it.
OBJECT_CANARY_RV_NAMES = {
    0: "CKR_OK", 1: "CKR_CANCEL", 5: "CKR_GENERAL_ERROR",
    17: "CKR_ATTRIBUTE_SENSITIVE", 18: "CKR_ATTRIBUTE_TYPE_INVALID",
    336: "CKR_BUFFER_TOO_SMALL",
}


def validate_object_canary_functions(document):
    """Exact independent aggregate ledger beside the retained raw-map oracle."""
    rows = document["functions"]
    require(isinstance(rows, list) and len(rows) == 104, "object canary requires all 104 fixture rows")
    wanted = {name: 6 if name == "C_GetAttributeValue" else 1 for name in OBJECT_CANARY_ORDINALS}
    seen_names, seen_targets, actual = set(), set(), {}
    for row in rows:
        exact_keys(row, {"names", "aliased", "target", "ordinals", "module", "module_ambiguous",
                         "module_unresolved", "calls", "errors", "pending_returns", "in_flight",
                         "latency_ns", "rv_counts", "rv_names", "forwarding_layer"}, "object function")
        names = row["names"]
        require(isinstance(names, list) and len(names) == 1 and isinstance(names[0], str),
                "object function requires one unaliased name")
        name = names[0]
        require(name not in seen_names and row["aliased"] is False, "duplicate/aliased object function")
        require(row["forwarding_layer"] is False, "object function must not be a forwarding layer")
        seen_names.add(name)
        target = json.dumps(row["target"], sort_keys=True, separators=(",", ":"))
        require(target not in seen_targets, "duplicate object function target")
        seen_targets.add(target)
        calls = row["calls"]
        # Fused u64 + strict ledger equality (no dead guard): any
        # u64 violation also fails the strict equality, so a split
        # type check would be unkilleable; the conjunction keeps every
        # refusal of both guards (and gains the strict-equality
        # refusals); no verdict flips from refuse to accept.
        require(
            u64(calls)
            and exact_equal(calls, wanted.get(name, 0)),
            "object function call count differs from workload ledger",
        )
        if calls:
            actual[name] = calls
            require(row["ordinals"] and exact_equal({entry["ordinal"] for entry in row["ordinals"]}, {OBJECT_CANARY_ORDINALS[name]}), "object function ordinal differs from named call")
        errors = 5 if name == "C_GetAttributeValue" else 0
        require(u64(row["errors"]) and exact_equal(row["errors"], errors), "object function error count differs")
        for field in ("pending_returns", "in_flight"):
            require(u64(row[field]) and exact_equal(row[field], 0), f"object function {field} must be zero")
        expected_rvs = ({f"0x{rv:016x}": 1 for rv in (0, 17, 18, 336, 5, 1)}
                        if name == "C_GetAttributeValue" else {"0x0000000000000000": 1} if calls else {})
        rvs = row["rv_counts"]
        require(isinstance(rvs, dict) and all(u64(count, positive=True) for count in rvs.values())
                and exact_equal(rvs, expected_rvs), "object function full-width RV counts differ from actual ledger")
        expected_names = ({f"0x{rv:016x}": OBJECT_CANARY_RV_NAMES[rv] for rv in (0, 17, 18, 336, 5, 1)}
                        if name == "C_GetAttributeValue" else {"0x0000000000000000": "CKR_OK"} if calls else {})
        rv_names = row["rv_names"]
        require(isinstance(rv_names, dict) and all(isinstance(label, str) for label in rv_names.values())
                and exact_equal(rv_names, expected_names), "object function CKR names differ from the registered table")
        latency = row["latency_ns"]
        exact_keys(latency, {"approximate", "p50", "p95", "p99", "total", "max"}, "object function latency")
        require(latency["approximate"] is True and u64(latency["total"]) and u64(latency["max"])
                and latency["max"] <= latency["total"], "invalid object function latency")
        for field in ("p50", "p95", "p99"):
            require(u64(latency[field]) if calls else latency[field] is None,
                    "object function latency lacks its exact call population")
    require(exact_equal(actual, wanted) and exact_equal(sum(actual.values()), 30), "object canary lacks the complete 30-call ledger")


# Every induced-gap lane holds its workload behind a go-file, so nothing has
# dlopened the provider when the observer attaches. Since 1d3837b the initial
# provider export hooks attach before readiness, so the workload's bootstrap
# calls trigger a live scan that corroborates the manifest mid-capture: the
# single-table providers (G2, G3) read `agreed`, while the version-matrix
# provider (G4, G5) yields a three-table scan subset and reads `conflict`.
# The gap being induced is never the discovery one.
#
# G1 is a single-table provider too, so it reads `agreed` like G2 and G3, and
# nothing in any lane is uncorroborated any more. Its 161 table entries are 159
# deduplicated targets plus one null-entry skip record per walking source:
# `src/plan.rs` `decoded_occurrence_count` keys targets across sources but skips
# per source, because a skip is a per-walk disclosure and a target is a physical
# thing. The same per-source keying is what doubles `evidence.skipped`, and
# `corroborate` decides `agreed` on the deduplicated targets, so 161 entries and
# an agreed module are one consistent statement, not a contradiction.


def validate_induced(lane, document):
    require_typed_entry(document)
    require(lane in {"G1", "G2", "G3", "G4", "G5"}, f"unknown induced lane: {lane}")
    exact_profile_v3_selection(document)
    require(document["capture"]["mode"] == "profile", document["capture"])
    require(document["capture"]["privacy_mode"] == "allowlisted", document["capture"])
    exact_capture_modules(document)
    ring_bytes = document["capture"].get("ring_bytes")
    require(
        isinstance(ring_bytes, int) and not isinstance(ring_bytes, bool)
        and 4096 <= ring_bytes <= 67108864 and ring_bytes & (ring_bytes - 1) == 0,
        f"invalid capture.ring_bytes: {ring_bytes!r}",
    )
    drain_ms = document["capture"].get("drain_interval_ms")
    # Fused drain guard (fix4): the uint check alone is vacuous (the
    # typed boundary refuses every non-u64 value first), so a split
    # guard would be unkilleable; fusing it with the 5ms floor keeps
    # every refusal of both (no verdict flips from refuse to accept),
    # killed by a well-typed out-of-range value. (uint() raises rather
    # than returning a bool, so the fused form inlines its condition.)
    require(
        isinstance(drain_ms, int)
        and not isinstance(drain_ms, bool)
        and 5 <= drain_ms <= 60000,
        f"invalid capture.drain_interval_ms: {drain_ms!r}",
    )
    evidence = document["evidence"]
    sources = [module["sources"] for module in evidence["discovery"]]
    require(sources == [["scan", "manifest"]], f"unexpected discovery sources: {sources}")
    outcomes = [module["corroboration"] for module in evidence["discovery"]]
    wanted_outcomes = [["conflict"]] if lane in {"G4", "G5"} else [["agreed"]]
    require(exact_equal(outcomes, wanted_outcomes), f"unexpected corroboration: {outcomes}")

    if lane == "G1":
        aliases = [["C_CancelFunction", "C_WaitForSlotEvent"]]
        # One null-entry disclosure per walking source: the manifest walk and
        # the live scan walk each report the provider's single NULL entry.
        skipped = [{"name": "C_GetFunctionStatus", "reason": "null pointer"}] * 2
        exact_shape(evidence, 161, 93, 186, G1_SURFACES, 1, "ok")
        exact_g1_surface_sources(evidence)
        exact_common(evidence, aliases=aliases, skipped=skipped, in_flight=0)
        exact_counters(evidence)
    elif lane == "G2":
        groups = evidence["aliased"]
        require(len(groups) == 1, f"G2 aliases: {groups}")
        require(len(groups[0]) == len(set(groups[0])) == 67, f"G2 alias group: {groups}")
        require("C_WaitForSlotEvent" not in groups[0], f"G2 stranded name was aliased: {groups}")
        exact_shape(evidence, 68, 2, 4, LEGACY_SURFACES + LEGACY_SURFACES, 0, "absent")
        exact_single_table_sources(evidence)
        exact_common(evidence, aliases=groups, skipped=[], in_flight=1)
        exact_counters(evidence)
    elif lane == "G3":
        exact_shape(evidence, 68, 68, 136, LEGACY_SURFACES + LEGACY_SURFACES, 0, "absent")
        exact_single_table_sources(evidence)
        exact_common(evidence, aliases=[], skipped=[], in_flight=0)
        require(evidence["event_loss"] > 0, f"event_loss: {evidence['event_loss']}")
        require(evidence["unmatched_closes"] in (0, 1), evidence["unmatched_closes"])
        actual = Counter()
        for item in document["functions"]:
            if item["calls"]:
                actual.update({name: item["calls"] for name in item["names"]})
        require(exact_equal(dict(actual), G3_COUNTS), f"G3 function counts: {dict(actual)}")
        exact_counters(
            evidence,
            dict(
                event_loss=evidence["event_loss"],
                unmatched_closes=evidence["unmatched_closes"],
            ),
        )
    elif lane == "G4":
        # Same unflagged version-matrix provider as the canary lanes:
        # counts, typed surfaces and exact table evidence together (no
        # terminal extra is admitted here: the shape stays exactly
        # sixteen).
        exact_matrix_observation(
            evidence,
            VERSION_SHAPE_SCANNED,
            tables=VERSION_TABLES_SCANNED,
            scan_records=MATRIX_SCAN_BASELINE_LP64,
            scan_baseline=[((2, 40), 68), ((2, 40), 68), ((3, 0), 92)],
            word=8,
            extras=None,
        )
        # Known-prefix scan (owner-approved 2026-09-27): the retired
        # version skip is never emitted, so G4 carries no discovery skip
        # (the induced gap is never the discovery one).
        exact_common(evidence, aliases=[], skipped=[], in_flight=9)
        exact_counters(evidence, {"discovery_conflicts": 1, "start_insert_failures": 8})
    else:
        exact_matrix_observation(
            evidence,
            VERSION_SHAPE_SCANNED,
            tables=VERSION_TABLES_SCANNED,
            scan_records=MATRIX_SCAN_BASELINE_LP64,
            scan_baseline=[((2, 40), 68), ((2, 40), 68), ((3, 0), 92)],
            word=8,
            extras=None,
        )
        exact_common(evidence, aliases=[], skipped=[], in_flight=0)
        exact_counters(
            evidence,
            {
                "discovery_conflicts": 1,
                "rv_update_failures": 9,
                "unregistered_mechanisms": 6,
                "async_orphans": 1,
            },
        )
        require(exact_equal(sum(item["calls"] for item in document["functions"]), 11), document["functions"])


def expected_counts(path):
    counts = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        name, wanted = line.split()
        require(name not in counts, f"duplicate expected function: {name}")
        counts[name] = int(wanted)
    return counts


MODULE_FIXTURE = {
    "path": "/opt/p11.so",
    "dev": [8, 1],
    "ino": 4242,
    "sha256": "11" * 32,
    "build_id": "aabb",
}

PROXY_MODULE_FIXTURE = {
    "path": "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8",
    "dev": [8, 2],
    "ino": 9999,
    "sha256": "22" * 32,
    "build_id": "ccdd",
}


def function_items(pairs, identity=None):
    """`functions[]` items as the producer emits them: every count
    attributed to a module, with the full always-emitted ledger keys
    (render.rs FunctionOut). Reduced rows are completed here, never
    relaxed at the boundary (fix5 ruling)."""
    if identity is None:
        identity = {key: MODULE_FIXTURE[key] for key in ("dev", "ino", "sha256")}
    return [
        {
            "names": names,
            "calls": calls,
            "module": identity,
            "module_ambiguous": False,
            "module_unresolved": False,
            "aliased": len(names) > 1,
            "target": {"object": dict(identity), "file_offset": 0x1000 + 16 * position},
            "ordinals": [],
            "forwarding_layer": False,
            "errors": 0,
            "pending_returns": 0,
            "in_flight": 0,
            "latency_ns": None,
            "rv_counts": {},
            "rv_names": {},
        }
        for position, (names, calls) in enumerate(pairs)
    ]


def discovery_fixture(sources=("scan",)):
    sources = list(sources)
    corroborated = sources in (
        ["scan", "manifest"],
        ["scan", "prearm"],
        ["scan", "manifest", "prearm"],
    )
    outcome = (
        "agreed"
        if corroborated
        else "uncorroborated"
        if sources and set(sources) <= {"manifest", "prearm"}
        else "single_source"
    )
    return [
        dict(
            MODULE_FIXTURE,
            objects=[
                dict(
                    MODULE_FIXTURE,
                    identity_source="mountinfo",
                    note=None,
                    sources=sources.copy(),
                )
            ],
            sources=sources,
            corroborated=corroborated,
            corroboration=[outcome],
            tables=[
                {
                    "version": [2, 40],
                    "entries": 68,
                    "source": source,
                    "file_offset": 0x1000 if source == "scan" else None,
                    "linkage": "exports" if source == "scan" else "manifest",
                    "exports_agreeing": 68 if source == "scan" else None,
                }
                # Packet 6.13: pre-arm emits proved offsets, never decoded
                # tables — a prearm fixture carries no prearm table.
                for source in sources
                if source in ("scan", "manifest")
            ],
            interfaces=0,
            skipped=[],
        )
    ]


def sync_discovery_counts(document):
    """Recompute discovery_uncorroborated from the installed rows.

    Fixture coherence helper (not a second oracle): mirrors the
    standalone/ignored/fallback count in
    exact_manifest_object_fallbacks, so a fixture that swaps
    discovery rows stays producer-shaped. Call after replacing
    evidence["discovery"].
    """
    rows = document["evidence"]["discovery"]
    standalone = sum(
        ("manifest" in module["sources"] or "prearm" in module["sources"])
        and not module["corroborated"]
        for module in rows
    )
    ignored = sum(
        outcome == "identity_mismatch"
        for module in rows
        for outcome in module["corroboration"]
    )
    fallbacks = document["evidence"]["manifest_object_fallbacks"]
    document["evidence"]["discovery_uncorroborated"] = (
        standalone + ignored + len(fallbacks)
    )


# An object-level scan loss after capture-output subject bounding.
DISCOVERY_SKIP = {
    "name": DISCOVERY_SUBJECT,
    "reason": TABLE_UNAVAILABLE,
}
# The one categorical discovery-skip item a canary lane may publish. The
# render layer flattens every internal object loss to a finite public reason,
# so a retained P-2 bracket refusal publishes byte-identical to the
# spec-mandated initial-set skip.
CANARY_DISCOVERY_SKIP = {
    "name": DISCOVERY_SUBJECT,
    "reason": DISCOVERY_UNAVAILABLE,
}
# Retired (owner-approved 2026-09-27): the F-14 future-minor disclosure
# item (`{discovery subject, unsupported ...}`) is gone with the scanner
# emission it mirrored. The reason string stays in DISCOVERY_REASONS so
# old captures still validate, but no canary lane may publish it — the
# categorical rule in `exact_canary_discovery_skips` fails it closed.


def loader_discovery_fixture(**overrides):
    """The always-present aggregate, zeroed. Overrides are `group.key=value`
    spellings written as `group__key`, so a fixture states exactly the one
    count it means to exercise."""
    aggregate = {
        group: {key: 0 for key in keys} for group, keys in LOADER_DISCOVERY_GROUPS.items()
    }
    aggregate |= {counter: 0 for counter in LOADER_DISCOVERY_COUNTERS}
    for name, value in overrides.items():
        group, _, key = name.partition("__")
        if key:
            aggregate[group][key] = value
        else:
            aggregate[group] = value
    return aggregate


def scheduling_fixture(**overrides):
    """Closed scheduling shape, idle. Overrides state the exercised counts."""
    fixture = {name: 0 for name in SCHEDULING_U64_KEYS}
    fixture["terminal_drain_bound"] = SCHEDULING_TERMINAL_DRAIN_BOUND
    fixture["terminal_drain_truncated"] = False
    fixture["sink_policy"] = SCHEDULING_SINK_POLICY
    fixture["phase_ms"] = {name: 0 for name in SCHEDULING_PHASE_KEYS}
    fixture["phase_mono_ns"] = {
        "attach_mono_ns": None,
        "loop_start_mono_ns": None,
        "loop_end_mono_ns": None,
        "loop_end_reason": "unstarted",
    }
    fixture["stage_ms"] = {name: 0 for name in SCHEDULING_STAGE_KEYS}
    fixture["stage_invocations"] = {name: 0 for name in SCHEDULING_STAGE_KEYS}
    fixture["longest_op"] = {name: None for name in SCHEDULING_LONGEST_OP_KEYS}
    fixture["inter_drain_gap"] = {"samples": 0} | {
        name: None for name in SCHEDULING_GAP_KEYS[1:]
    }
    fixture["newcomer_queue"] = {name: 0 for name in SCHEDULING_NEWCOMER_U64_KEYS} | {
        name: None for name in SCHEDULING_NEWCOMER_NULLABLE_KEYS
    }
    null_sample = {name: None for name in SCHEDULING_RESOURCE_SAMPLE_KEYS}
    fixture["resource"] = {
        "samples": 0,
        "max_rss_kb": None,
        "start": dict(null_sample),
        "readiness": dict(null_sample),
        "end": dict(null_sample),
        "last_periodic": dict(null_sample),
    }
    for name, value in overrides.items():
        require(
            name in SCHEDULING_KEYS,
            f"unknown scheduling fixture override: {name}",
        )
        fixture[name] = value
    return fixture


def kernel_control_fixture():
    return {
        "capture_halted": False,
        "owner_poison": [],
        "owner_admission_failures": 0,
        "identity_unavailable": 0,
        "identity_budget_exhausted": False,
        "root_affiliation_failures": [],
    }


def version_tables_fixture(counter):
    # Producer order: the scan block first, then the manifest block.
    tables = []
    scan_rows = []
    for key, count in counter.items():
        if key[0] != "scan":
            continue
        for _ in range(count):
            scan_rows.append(key)
    # Disjoint synthetic offsets, not a claim about one linker layout.
    for index, key in enumerate(scan_rows):
        (major, minor), entries = key[1], key[2]
        contract = MATRIX_SCAN_ROW_CONTRACT.get(((major, minor), entries))
        if contract is None:
            linkage, agreeing = "heuristic", None
        else:
            linkages, agreeing = contract
            linkage = "live_return" if "live_return" in linkages else "heuristic"
        tables.append(
            {
                "source": "scan",
                "version": [major, minor],
                "entries": entries,
                "file_offset": 4096 * (index + 1),
                "linkage": linkage,
                "exports_agreeing": agreeing,
            }
        )
    manifest_need = Counter(
        (tuple(version), entries)
        for (source, version, entries), count in counter.items()
        if source == "manifest"
        for _ in range(count)
    )
    for row in MATRIX_MANIFEST_TABLES:
        key = (tuple(row["version"]), row["entries"])
        if manifest_need[key] > 0:
            manifest_need[key] -= 1
            tables.append(dict(row))
    return tables


def canary_surface_dicts(module_path, scan_records):
    """Typed canary surface dicts for fixtures: the thirteen derived
    manifest records plus one "<module> table M.m" dict per scan record."""
    dicts = [
        {
            "source": source,
            "walk": walk,
            "acquisition": acquisition,
            "functions": functions,
        }
        for source, walk, acquisition, functions in MATRIX_MANIFEST_RECORDS
    ]
    dicts.extend(
        {
            "source": f"{module_path} table {major}.{minor}",
            "walk": walk,
            "acquisition": "ok",
            "functions": functions,
        }
        for major, minor, walk, functions in scan_records
    )
    return dicts


def evidence_fixture(surfaces, sources=("scan",), discovery_skipped=0):
    return {
        "authority": "hash-pinned",
        "discovery": discovery_fixture(sources),
        "manifest_object_fallbacks": [],
        "modules_skipped": [],
        "scan_unavailable": None,
        "scan_ms": 3,
        "table_entries": 0,
        "slots": 0,
        "active_slots": 0,
        "attached_probes": 0,
        "attach_failures": [],
        "aliased": [],
        "skipped": [dict(DISCOVERY_SKIP) for _ in range(discovery_skipped)],
        "in_flight_at_end": 0,
        "surfaces": [
            {
                "walk": walk,
                "functions": functions,
                "acquisition": "ok",
                "source": "legacy_function_list",
            }
            for (walk, functions), count in surfaces.items()
            for _ in range(count)
        ],
        "vendor_interfaces": 0,
        "interface_list": "absent",
        # Live discovery published nothing: no measured hook gap, no pause
        # authorization, and an all-zero loader aggregate that is still
        # present, because absence of the key is not absence of the fact.
        "attach_gap_ms": None,
        "pause": "none",
        **{name: 0 for name in PAUSE_COUNTERS},
        "pause_engine_incomplete_retirements": 0,
        "loader_discovery": loader_discovery_fixture(),
        **{name: 0 for name in COUNTERS},
        # A fixture is self-consistent: a module only the manifest described is
        # uncorroborated, by definition of the word.
        "discovery_uncorroborated": (
            1 if list(sources) and set(sources) <= {"manifest", "prearm"} else 0
        ),
        "discovery_uncorroborated_candidates": 0,
        "nest_suppressed": 0,
        "semantic_key_budget": SEMANTIC_KEY_BUDGET,
        "unregistered_standard_layout_mechanisms": 0,
        "templates_truncated": False,
        "provider_changed": False,
        "ring_accounting": {},
        "scheduling": scheduling_fixture(),
        "kernel_control": kernel_control_fixture(),
        "completeness": "PARTIAL",
        # SYSPLAN residual: unproven drain, concrete gap, clean preflight,
        # no handoff, no env switches live.
        "drain_proven": False,
        "stop_quiescence": {
            "state": "unproven", "post_q_events": False, "post_q_discovery": False,
        },
        "verdict_detail": "concrete_gap",
        "semantic_unverified_slots": 0,
        "unprotected_live_windows": 0,
        "module_unresolved_slots": 0,
        "gap_classes": {
            "observation": {"status": "lossy", "causes": []},
            "attribution": {"status": "attested", "causes": []},
            "semantics": {"status": "complete", "causes": []},
            "open_calls": 0,
            "settlement": "unproven",
            "stdout_data_sink": False,
        },
        "uretprobe_override": None,
        "handoff_child_pid": None,
        "pid_namespace": {"observer": "initial", "kernel_pids": "initial", "proc_pids": "observer"},
        "p11scope_env": [],
    }


def document_fixture(evidence, *, schema=PROFILE_SCHEMA, mode="profile", privacy="allowlisted"):
    evidence = copy.deepcopy(evidence)
    if schema in (PROFILE_SCHEMA, METRICS_SCHEMA):
        # The fixture's capture scope is `pid` (below), behind per-offset links.
        evidence.setdefault("attach_backend", {
            "selection": "auto", "fallback": None, "scope_filter": "perf-task+bpf",
        })
        evidence.setdefault("object_capture", {"available": True, "reason": None})
    if schema == PROFILE_SCHEMA:
        evidence.setdefault("interface_selection", {
            "providers": [], "standard_exports": [], "inventory_surfaces": [],
            "tuples": [], "selection_truncated": False,
        })
        evidence.setdefault("attach_mechanisms", [] if evidence["attached_probes"] == 0 else ["per-offset"])
        evidence.setdefault("pid_descendant_gaps", 0)
        evidence.setdefault("multi_rebuild_gaps", 0)
        evidence.setdefault("pid_descendant_gaps_admitted", 0)
        evidence.setdefault("member_stop_attached", 0)
        evidence.setdefault("member_stop_unattached", 0)
        evidence.setdefault("learned_staged_files", 0)
        evidence.setdefault("learned_event_loss", 0)
        evidence.setdefault("learned_cap_skipped", 0)
        evidence.setdefault("learned_proof_gaps", 0)
    elif schema in (METRICS_SCHEMA, HISTORICAL_METRICS_SCHEMA):
        if schema == METRICS_SCHEMA:
            # v0.7.2 metrics disclosure: current metrics documents
            # carry the shared gap and learned counts; only
            # selection state stays profile-only.
            for field in METRICS_V3_FIELDS:
                evidence.setdefault(field, 0)
            for field in PROFILE_ONLY_V3_FIELDS:
                evidence.pop(field, None)
        else:
            for field in PROFILE_V3_FIELDS:
                evidence.pop(field, None)
        if schema == HISTORICAL_METRICS_SCHEMA:
            evidence.pop("attach_backend", None)
            evidence.pop("object_capture", None)
            evidence.pop("ring_accounting", None)
            evidence.pop("task_uprobe_link_losses", None)
            evidence.pop("abi_refusals", None)
            evidence.pop("nest_untracked", None)
            evidence.pop("nest_suppressed", None)
            evidence.pop("semantic_history_drops", None)
            evidence.pop("unpublished_mechanisms", None)
            evidence.pop("mechanism_id_overflow", None)
            evidence.pop("scheduling", None)
            evidence.pop("active_slots", None)
            evidence.pop("semantic_key_budget", None)
            evidence.pop("unregistered_standard_layout_mechanisms", None)
            evidence.pop("kernel_control", None)
            for field in RESIDUAL_EVIDENCE_KEYS | VERDICT_CLASS_KEYS:
                evidence.pop(field, None)
    settle_fixture_verdict(evidence)
    capture = {
        "mode": mode,
        "privacy_mode": privacy,
        # Effective capture tuning, disclosed by every real capture.
        "ring_bytes": 262144,
        "drain_interval_ms": 1000,
        # v2: one entry per discovered module, projected from the evidence.
        "modules": [
            {key: module[key] for key in ("path", "dev", "ino", "sha256", "build_id")}
            for module in evidence["discovery"]
        ],
    }
    if schema != HISTORICAL_METRICS_SCHEMA:
        # Current v3 profile/metrics captures disclose which scope selected
        # them; the retained v2-metrics shape predates the field.
        capture["scope"] = "pid"
    if schema == PROFILE_SCHEMA:
        lane = PROFILE_LANE
    elif schema == METRICS_SCHEMA:
        lane = METRICS_LANE
    else:
        lane = METRICS_LANE
    document = {
        "schema": schema,
        "lane": lane,
        "capture": capture,
        "evidence": evidence,
        "functions": [],
    }
    if schema == PROFILE_SCHEMA:
        # The profile branch requires the semantic sections (the
        # checker never reads them; shapes mirror the empty producer
        # sections in tests/fixtures/nullable-pairs/profile-none.json).
        document.update(
            mechanisms=[],
            sessions={"async_opened": 0, "balance": 0, "closed": 0,
                      "inherited": 0, "opened": 0, "peak_concurrent": 0},
            logins={},
            templates={"note": "template capture was disabled by "
                               "allowlisted capture policy; an empty "
                               "operation list is not evidence that no "
                               "template was used",
                       "operations": []},
            cgroups=[],
        )
    return document


def exit_rescan_doc(base):
    """Self-test fixture: `base` plus one owed exit-rescan disclosure."""
    doc = copy.deepcopy(base)
    doc["evidence"].update(
        exit_rescan_processes=2,
        exit_rescan_calls=5,
        exit_rescan_list=[
            {"pid": 41, "start_time": 7, "executable": None,
             "executable_unknown": "not_retained", "calls": 5,
             "unscanned_mapping": False},
            {"pid": 90, "start_time": None, "executable": "/usr/bin/p11-kit",
             "calls": 0, "unscanned_mapping": True},
        ],
        exit_rescan_list_dropped=0,
    )
    doc["evidence"]["skipped"] = list(doc["evidence"].get("skipped") or []) + [
        {"name": "discovery subject", "reason": EXIT_RESCAN_REASON}
    ]
    settle_fixture_verdict(doc)
    return doc


def exit_rescan_self_test(base):
    """Positive exit-rescan disclosure plus one killing mutant per guard."""
    good = exit_rescan_doc(base)
    exact_profile_v3_selection(good)
    # Past the list limit: the overflow is counted, the total unknown
    # only through an unknown entry or a dropped one.
    full = exit_rescan_doc(base)
    entry = full["evidence"]["exit_rescan_list"][0]
    full["evidence"]["exit_rescan_list"] = [
        dict(entry, pid=100 + index, calls=1) for index in range(EXIT_RESCAN_LIST_LIMIT)
    ]
    full["evidence"].update(
        exit_rescan_processes=EXIT_RESCAN_LIST_LIMIT + 3,
        exit_rescan_list_dropped=3,
        exit_rescan_calls=None,
    )
    settle_fixture_verdict(full)
    exact_profile_v3_selection(full)
    # A failed executable sample is its own typed unknown.
    unreadable = exit_rescan_doc(base)
    unreadable["evidence"]["exit_rescan_list"][0]["executable_unknown"] = "unreadable"
    exact_profile_v3_selection(unreadable)
    # A held process never proven exited is a named discovery row of its
    # own, beside or without the proven-exit disclosure.
    unproven = exit_rescan_doc(base)
    unproven["evidence"]["skipped"].append(
        {"name": "discovery subject", "reason": EXIT_RESCAN_UNPROVEN_REASON}
    )
    settle_fixture_verdict(unproven)
    exact_profile_v3_selection(unproven)
    first = lambda d: d["evidence"]["exit_rescan_list"][0]
    second = lambda d: d["evidence"]["exit_rescan_list"][1]
    for mutate in (
        lambda d: d["evidence"].pop("exit_rescan_calls"),
        lambda d: d["evidence"].pop("exit_rescan_list_dropped"),
        lambda d: d["evidence"].update(exit_rescan_processes=0),
        lambda d: d["evidence"].update(exit_rescan_calls=-1),
        lambda d: d["evidence"].update(exit_rescan_list_dropped=-1),
        lambda d: d["evidence"].update(exit_rescan_list={}),
        lambda d: d["evidence"].update(exit_rescan_processes=3),
        lambda d: d["evidence"].update(exit_rescan_processes=3, exit_rescan_list_dropped=1),
        lambda d: first(d).update(comm="secret-canary"),
        lambda d: first(d).pop("unscanned_mapping"),
        lambda d: first(d).update(pid=0),
        lambda d: first(d).update(start_time=-1),
        lambda d: first(d).pop("executable_unknown"),
        lambda d: first(d).update(executable_unknown="secret-canary"),
        lambda d: second(d).update(executable="relative/name"),
        lambda d: second(d).update(executable_unknown="not_retained"),
        lambda d: first(d).update(calls=-1),
        lambda d: first(d).update(unscanned_mapping=1),
        lambda d: d["evidence"]["exit_rescan_list"].reverse(),
        lambda d: first(d).update(calls=None),
        lambda d: d["evidence"].update(exit_rescan_calls=6),
        lambda d: d["evidence"].update(exit_rescan_calls=None),
        lambda d: d["evidence"].update(skipped=[
            row for row in d["evidence"]["skipped"] if row["reason"] != EXIT_RESCAN_REASON
        ]),
        lambda d: d["evidence"]["skipped"].append(
            {"name": "discovery subject", "reason": EXIT_RESCAN_REASON}
        ),
        lambda d: [d["evidence"].pop(key) for key in sorted(EXIT_RESCAN_KEYS)],
        # Bool/uint confusion shapes plus a coherent over-limit list
        # (only the bound refuses). Entry-level shapes die at the typed
        # boundary now; the dropped/entry-calls shapes still kill only
        # via their type checks (bool arithmetic erases the type inside
        # the sums: 16 + True == 17), and the processes/calls guards
        # are killed by the direct coherent-state negatives below.
        lambda d: d["evidence"].update(
            exit_rescan_processes=True,
            exit_rescan_list=[d["evidence"]["exit_rescan_list"][0]],
            exit_rescan_list_dropped=0,
        ),
        lambda d: (first(d).update(calls=1),
                   d["evidence"].update(exit_rescan_calls=True)),
        lambda d: d["evidence"].update(
            exit_rescan_processes=EXIT_RESCAN_LIST_LIMIT + 1,
            exit_rescan_list=[
                dict(d["evidence"]["exit_rescan_list"][0], pid=100 + index,
                     calls=1)
                for index in range(EXIT_RESCAN_LIST_LIMIT)
            ],
            exit_rescan_list_dropped=True,
            exit_rescan_calls=None,
        ),
        lambda d: d["evidence"].update(
            exit_rescan_processes=EXIT_RESCAN_LIST_LIMIT + 1,
            exit_rescan_list=[
                dict(d["evidence"]["exit_rescan_list"][0], pid=100 + index,
                     calls=1)
                for index in range(EXIT_RESCAN_LIST_LIMIT + 1)
            ],
            exit_rescan_list_dropped=0,
            exit_rescan_calls=EXIT_RESCAN_LIST_LIMIT + 1,
        ),
        lambda d: (first(d).update(calls=True),
                   d["evidence"].update(exit_rescan_calls=1)),
    ):
        bad = exit_rescan_doc(base)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_profile_v3_selection(bad))
    # Fix4 Class B (F2/F3): coherent states the strict siblings pass.
    # Direct exact_exit_rescans calls, bypassing the entry boundary on
    # purpose: the original refuses at each guard while the guard-removed
    # mutant accepts. Entry-level equivalents die
    # at the boundary (matrix cases).
    zeroed = exit_rescan_doc(base)["evidence"]
    zeroed.update(exit_rescan_processes=0, exit_rescan_calls=0,
                  exit_rescan_list=[], exit_rescan_list_dropped=0)
    rejected(lambda: exact_exit_rescans(zeroed))
    boolfull = exit_rescan_doc(base)["evidence"]
    entry = dict(boolfull["exit_rescan_list"][0])
    boolfull.update(
        exit_rescan_processes=EXIT_RESCAN_LIST_LIMIT + 1,
        exit_rescan_calls=True,
        exit_rescan_list=[
            dict(entry, pid=100 + index, calls=0)
            for index in range(EXIT_RESCAN_LIST_LIMIT)
        ],
        exit_rescan_list_dropped=1,
    )
    rejected(lambda: exact_exit_rescans(boolfull))


def rejected(action):
    try:
        action()
    except AssertionError:
        return
    raise AssertionError("mutated fixture was accepted")


# Committed transcription drift rows: (name, find, replace, message).
# Each mutates a temp copy of the live fixture exactly once and must fail
# the transcription oracle with its message — the first-firing pin for
# that drift. One row per guard keeps every pin killed mechanically.
MATRIX_FIXTURE_DRIFT_ROWS = (
    ("defines-unique",
     "#define LEGACY_MAJOR 2\n",
     "#define LEGACY_MAJOR 2\n#define LEGACY_MAJOR 2\n",
     "LEGACY_MAJOR default is not unique"),
    ("config-defaults",
     "#define LEGACY_MAJOR 2",
     "#define LEGACY_MAJOR 3",
     "canary build defaults drifted"),
    ("export-decl-function-list",
     "CK_RV C_GetFunctionList(void **out);",
     "CK_RV C_GetFunctionListed(void **out);",
     "export declaration drifted"),
    ("export-decl-interface-list",
     "CK_RV C_GetInterfaceList(CK_INTERFACE *out, CK_ULONG *count);",
     "CK_RV C_GetInterfaceListed(CK_INTERFACE *out, CK_ULONG *count);",
     "export declaration drifted"),
    ("export-decl-interface",
     "CK_RV C_GetInterface(void *name, void *version, void **out, CK_FLAGS flags);",
     "CK_RV C_GetInterfaced(void *name, void *version, void **out, CK_FLAGS flags);",
     "export declaration drifted"),
    ("name-exact",
     'static char exact[] = "PKCS 11";',
     'static char exact[] = "PKCS 12";',
     "exact name bytes drifted"),
    ("name-alternate",
     'static char alternate[] = "Acme Standard ABI";',
     'static char alternate[] = "Acme Standard ABX";',
     "alternate name bytes drifted"),
    ("name-deceptive",
     'static char deceptive[] = "Vendor Pretend";',
     'static char deceptive[] = "Vendor Pretenx";',
     "deceptive name bytes drifted"),
    ("pinned-unique",
     "static void fill_table(Table *table, CK_BYTE major, CK_BYTE minor, int anchors) {\n",
     "static void fill_table(Table *table, CK_BYTE major, CK_BYTE minor, int anchors) {\n"
     "static void fill_table(Table *table, CK_BYTE major, CK_BYTE minor, int anchors) {\n",
     "fill_table signature drifted"),
    ("fill-body",
     "    if (anchors) {\n",
     "    if (anchors) {\n    if (anchors) {\n",
     "fill_table body drifted"),
    ("version-assign",
     "table->version = (CK_VERSION){major, minor};",
     "table->version = (CK_VERSION){major, major};",
     "version assignment drifted"),
    ("stubs-fill",
     "for (int i = 0; i < 104; i++) table->functions[i] = stubs[i];",
     "for (int i = 0; i < 103; i++) table->functions[i] = stubs[i];",
     "stubs fill drifted"),
    ("anchor3",
     "table->functions[3] = (void *)C_GetFunctionList;",
     "table->functions[3] = stubs[3];",
     "C_GetFunctionList anchor drifted"),
    ("anchor68",
     "table->functions[68] = (void *)C_GetInterfaceList;",
     "table->functions[68] = stubs[68];",
     "C_GetInterfaceList anchor drifted"),
    ("anchor69",
     "table->functions[69] = (void *)C_GetInterface;",
     "table->functions[69] = stubs[69];",
     "C_GetInterface anchor drifted"),
    ("anchor-order",
     "table->functions[68] = (void *)C_GetInterfaceList;\n"
     "        table->functions[69] = (void *)C_GetInterface;",
     "table->functions[69] = (void *)C_GetInterface;\n"
     "        table->functions[68] = (void *)C_GetInterfaceList;",
     "anchor block reordered"),
    ("untrusted0",
     "table->functions[0] = (void *)write; /* preloaded libc, not provider-owned */",
     "table->functions[0] = (void *)read; /* preloaded libc, not provider-owned */",
     "untrusted-targets block drifted"),
    ("untrusted1",
     "table->functions[1] = (void *)&legacy; /* mapped, but not executable */",
     "table->functions[1] = (void *)&t240; /* mapped, but not executable */",
     "untrusted-targets block drifted"),
    ("assign-count",
     "for (int i = 0; i < 104; i++) table->functions[i] = stubs[i];\n",
     "for (int i = 0; i < 104; i++) table->functions[i] = stubs[i];\n"
     "    table->functions[5] = 0;\n",
     "function-word assignments drifted"),
    ("legacy-guard",
     "if (LEGACY_PADDING)",
     "if (LEGACY_PADDING && 1)",
     "legacy padding guard drifted"),
    ("sparse-guard",
     "if (SPARSE_LEGACY >= -1) {",
     "if (SPARSE_LEGACY >= -2) {",
     "sparse legacy guard drifted"),
    ("iface-count",
     "CK_ULONG needed = MATRIX_INTERFACES ? (SINGLE_INTERFACE ? 1 : 13) : 0;",
     "CK_ULONG needed = MATRIX_INTERFACES ? (SINGLE_INTERFACE ? 1 : 12) : 0;",
     "interface count literal drifted"),
    ("filled-twice",
     "    fill_table(&t30, 3, 0, 1);\n",
     "    fill_table(&t30, 3, 0, 1);\n    fill_table(&t30, 3, 0, 1);\n",
     "table filled twice"),
    ("anchor-token",
     "fill_table(&t32, INTERFACE_MAJOR, INTERFACE_MINOR, 1);",
     "fill_table(&t32, INTERFACE_MAJOR, INTERFACE_MINOR, 2);",
     "anchor token is not 0/1"),
    ("tables-equal",
     "fill_table(&t30, 3, 0, 1);",
     "fill_table(&t30, 3, 1, 1);",
     "tables drifted"),
    ("single-unique",
     "        if (SINGLE_INTERFACE) {\n",
     "        if (SINGLE_INTERFACE) {\n        if (SINGLE_INTERFACE) {\n",
     "single-interface branch drifted"),
    ("split-unique",
     "        } else {\n",
     "        } else {\n        } else {\n",
     "branch split drifted"),
    ("row-twice",
     "            out[0] = (CK_INTERFACE){exact, &t240, 0};\n",
     "            out[0] = (CK_INTERFACE){exact, &t240, 0};\n"
     "            out[0] = (CK_INTERFACE){exact, &t240, 0};\n",
     "row published twice"),
    ("name-drift",
     "out[1] = (CK_INTERFACE){exact, &t30, 0};",
     "out[1] = (CK_INTERFACE){exactx, &t30, 0};",
     "interface name drifted"),
    ("table-drift",
     "out[1] = (CK_INTERFACE){exact, &t30, 0};",
     "out[1] = (CK_INTERFACE){exact, t30, 0};",
     "interface table drifted"),
    ("rows-range",
     "            out[5] = (CK_INTERFACE){exact, &tunknown, 0};\n",
     "",
     "interface rows drifted"),
    ("ifaces-equal",
     "out[1] = (CK_INTERFACE){exact, &t30, 0};\n"
     "            out[2] = (CK_INTERFACE){exact, &t31, 0};",
     "out[1] = (CK_INTERFACE){exact, &t31, 0};\n"
     "            out[2] = (CK_INTERFACE){exact, &t30, 0};",
     "interfaces drifted"),
    ("byte-exact",
     "/* Function-table ABI fixture.",
     "/* Function-table ABI fixture!",
     "bytes drifted at offset"),
)


def run_transcription_drift_rows():
    """Each committed drift row must fail transcription with its message."""
    global matrix_fixture_path
    live_text = matrix_fixture_path().read_text(encoding="utf-8")
    saved = matrix_fixture_path
    try:
        with tempfile.TemporaryDirectory() as tmp:
            drifted = Path(tmp) / "version_matrix.c"
            for name, find, replace, message in MATRIX_FIXTURE_DRIFT_ROWS:
                require(
                    live_text.count(find) == 1,
                    f"drift {name} does not apply exactly once",
                )
                drifted.write_text(
                    live_text.replace(find, replace, 1), encoding="utf-8")
                matrix_fixture_path = lambda: drifted
                try:
                    matrix_fixture_transcription_matches_source()
                except AssertionError as error:
                    require(
                        message in str(error),
                        f"drift {name} died elsewhere: {error}",
                    )
                else:
                    raise AssertionError(f"drift {name} was accepted")
    finally:
        matrix_fixture_path = saved


def run_derivation_whitebox_rows():
    """Derivation guards must fire on hostile inputs (white-box)."""
    global MATRIX_FIXTURE_TABLES, MATRIX_FIXTURE_INTERFACES
    saved_tables = MATRIX_FIXTURE_TABLES
    saved_ifaces = MATRIX_FIXTURE_INTERFACES
    base_tables = copy.deepcopy(saved_tables)
    base_ifaces = [tuple(row) for row in saved_ifaces]
    try:
        surfaced9 = [tuple(r) for r in base_ifaces]
        surfaced9[9] = ("deceptive", "t32")
        surfaced9[6] = ("alternate", "tbad")
        rows = (
            ("null-non-exact",
             base_tables,
             [tuple(r) if i != 11 else ("alternate", None)
              for i, r in enumerate(base_ifaces)],
             derive_matrix_manifest_records,
             "only the exact row has a null table"),
            ("vendor-count",
             {**base_tables, "tbad": (3, 2, True, False)},
             base_ifaces,
             derive_matrix_manifest_records,
             "vendor rows: 0"),
            ("surfaces-count",
             base_tables,
             tuple(base_ifaces) + (("alternate", "t32"),),
             derive_matrix_manifest_records,
             "surfaces: 14"),
            ("interface9",
             base_tables,
             surfaced9,
             derive_matrix_manifest_records,
             "interface[9] must stay vendor-only"),
            ("tables-rows",
             base_tables,
             [tuple(r) for i, r in enumerate(base_ifaces) if i != 10],
             derive_matrix_manifest_tables,
             "interface rows drifted"),
        )
        for name, tables, ifaces, derive, message in rows:
            MATRIX_FIXTURE_TABLES = tables
            MATRIX_FIXTURE_INTERFACES = ifaces
            try:
                derive()
            except AssertionError as error:
                require(
                    message in str(error),
                    f"derivation {name} died elsewhere: {error}",
                )
            else:
                raise AssertionError(f"derivation {name} was accepted")
    finally:
        MATRIX_FIXTURE_TABLES = saved_tables
        MATRIX_FIXTURE_INTERFACES = saved_ifaces


def _boundary_self_test():
    """Product-schema boundary batteries: every form accepts its valid
    documents and refuses its violations through the entries' own first
    call. Each negative is boundary-first (a doc the lane logic would
    otherwise accept or crash on), so neutering _refuse_boundary dies
    here — the wiring proof. Per-field killing is the
    overlay mutation sweep's job (test_evidence_boundary.py)."""
    base = evidence_fixture({})
    profile = document_fixture(
        base, schema=PROFILE_SCHEMA, mode="profile", privacy="allowlisted"
    )
    metrics = document_fixture(
        base, schema=METRICS_SCHEMA, mode="metrics", privacy="aggregate-only"
    )
    retained = document_fixture(
        base, schema=HISTORICAL_METRICS_SCHEMA, mode="metrics",
        privacy="aggregate-only",
    )
    trace = copy.deepcopy(profile["evidence"])
    trace.update(
        privacy_mode="allowlisted", capture_aborted=None, final_drain=False,
        counters_available=True, trace_truncated=False,
    )
    require_typed_entry(profile)
    require_typed_entry(metrics)
    require_typed_entry(retained)
    require_typed_entry(trace)
    wish = function_items([(["C_GetFunctionList"], 1)])[0]
    owned = copy.deepcopy(profile)
    owned["functions"] = [wish]
    require_typed_entry(owned)

    def mutate(base_document):
        return copy.deepcopy(base_document)

    cases = []
    bad = mutate(profile)
    bad["evidence"]["zz_boundary_extra"] = 1
    cases.append(bad)
    bad = mutate(profile)
    del bad["evidence"]["slots"]
    cases.append(bad)
    bad = mutate(profile)
    bad["evidence"]["slots"] = True
    cases.append(bad)
    bad = mutate(profile)
    bad["evidence"]["attach_failures"] = [{"slot": 3}]
    cases.append(bad)
    bad = mutate(profile)
    bad["evidence"]["final_drain"] = False
    cases.append(bad)
    bad = mutate(profile)
    bad["evidence"]["caller_reasons_overflow"] = {
        "folded_lines": 2, "folded_rows": 1,
    }
    cases.append(bad)
    bad = mutate(profile)
    bad["evidence"]["slot_sizing"] = dict(
        requested_slots=64, effective_slots=64, possible_cpus=8,
        mem_total_bytes=1, budget_bytes=1, stats_bytes="x",
    )
    cases.append(bad)
    bad = mutate(profile)
    bad["functions"] = [dict(wish, module={})]
    cases.append(bad)
    bad = mutate(profile)
    row = dict(wish)
    del row["calls"]
    bad["functions"] = [row]
    cases.append(bad)
    bad = mutate(profile)
    bad["functions"] = [dict(wish, calls="1")]
    cases.append(bad)
    bad = mutate(profile)
    bad["capture"]["modules"] = [dict(bad["capture"]["modules"][0])]
    del bad["capture"]["modules"][0]["build_id"]
    cases.append(bad)
    bad = mutate(profile)
    bad["evidence"]["discovery"] = [dict(bad["evidence"]["discovery"][0])]
    bad["evidence"]["discovery"][0]["dev"] = [8, True]
    cases.append(bad)
    bad = mutate(profile)
    bad["evidence"]["discovery"] = [dict(bad["evidence"]["discovery"][0])]
    del bad["evidence"]["discovery"][0]["sha256"]
    cases.append(bad)
    bad = mutate(profile)
    bad["schema"] = "WRONG-schema"
    cases.append(bad)
    bad = mutate(retained)
    del bad["evidence"]["slots"]
    cases.append(bad)
    bad = mutate(retained)
    bad["evidence"]["scheduling"] = "x"
    cases.append(bad)
    bad = mutate(trace)
    del bad["final_drain"]
    cases.append(bad)
    bad = mutate(trace)
    bad["final_drain"] = "x"
    cases.append(bad)
    bad = mutate(trace)
    bad["zz_boundary_extra"] = 1
    cases.append(bad)
    bad = mutate(trace)
    bad["caller_reasons_overflow"] = {"folded_lines": 0, "folded_rows": 1}
    cases.append(bad)
    cases.append([1, 2])
    cases.append({"functions": []})
    for index, bad_document in enumerate(cases):
        try:
            require_typed_entry(bad_document)
        except AssertionError as error:
            require(
                "evidence-boundary: " in str(error),
                f"boundary case {index} died elsewhere: {error}",
            )
        else:
            raise AssertionError(f"boundary case {index} was accepted")
    # Additive positives: slot_sizing rides live lanes, the caller fold
    # rides terminal traces.
    sized = mutate(profile)
    sized["evidence"]["slot_sizing"] = dict(
        requested_slots=64, effective_slots=64, possible_cpus=8,
        mem_total_bytes=1, budget_bytes=1, stats_bytes=1,
    )
    require_typed_entry(sized)
    folded = mutate(trace)
    folded["caller_reasons_overflow"] = {
        "folded_lines": 2, "folded_rows": 1,
    }
    require_typed_entry(folded)


def self_test():
    # Exercise the legacy reader directly. A schema rejection upstream
    # must not hide a missing guard here, including when the internal
    # column is the only unread part of a collection.
    legacy = dict(unread_stats=0, unread_internal=1, rv_failed=False,
                  unknown_evidence=[])
    exact_legacy_collection(legacy)
    exact_legacy_collection(dict(legacy, unread_internal=0, unknown_evidence=[
        "nest_suppressed", "nest_untracked"]))
    for change in (
        dict(extra=0),
        dict(unread_stats=True),
        dict(unread_internal=True),
        dict(rv_failed=0),
        dict(unknown_evidence=[[]]),
        dict(unknown_evidence=["nest_untracked", "nest_suppressed"]),
        dict(unread_internal=0),
    ):
        rejected(lambda change=change: exact_legacy_collection(dict(legacy, **change)))
    helper_calls = helper_selection_call_count()
    roles = {"observer_calls": 0, "inspect_calls": 0, "helper_calls": helper_calls}
    exact_role_counts(roles)
    reversed_roles = {"observer_calls": 10, "inspect_calls": 0, "helper_calls": 0}
    rejected(lambda: exact_role_counts(reversed_roles))
    print("observer and inspect make zero calls; only the offline helper makes ten: OK")
    clean_evidence = evidence_fixture(LEGACY_SURFACES)
    # Scan-only surfaces carry the scanned table's label (real captures:
    # "{path} table 2.40", never the manifest-only legacy label).
    clean_evidence["surfaces"][0]["source"] = (
        f"{clean_evidence['discovery'][0]['path']} table 2.40"
    )
    clean_evidence.update(table_entries=68, slots=68, active_slots=68, attached_probes=136)
    clean = document_fixture(
        clean_evidence,
        schema=METRICS_SCHEMA,
        mode="metrics",
        privacy="aggregate-only",
    )
    clean["functions"] = function_items(
        [(["C_GetFunctionList"], 1), (["C_Initialize"], 1)]
    )
    validate_clean_metrics(clean, {"C_Initialize": 1})
    # Host-sized ceiling disclosure (schema v3 `slot_sizing`): the
    # documented downsized shape rides the clean metrics lane, as does the
    # 512 floor even though its estimated cost exceeds the budget. The key
    # is informational only: completeness is untouched either way.
    sized = copy.deepcopy(clean)
    sized["evidence"]["slot_sizing"] = {
        "requested_slots": 2112,
        "effective_slots": 662,
        "possible_cpus": 256,
        "mem_total_bytes": 2147483648,
        "budget_bytes": 67108864,
        "stats_bytes": 67072000,
    }
    validate_clean_metrics(sized, {"C_Initialize": 1})
    floored = copy.deepcopy(clean)
    floored["evidence"]["slot_sizing"] = {
        "requested_slots": 2112,
        "effective_slots": 512,
        "possible_cpus": 4096,
        "mem_total_bytes": 1073741824,
        "budget_bytes": 67108864,
        "stats_bytes": 889323520,
    }
    validate_clean_metrics(floored, {"C_Initialize": 1})
    for carrying in (sized, floored):
        require(
            carrying["evidence"]["completeness"] == clean["evidence"]["completeness"],
            "slot_sizing alone must not move completeness",
        )

    def resize(sizing, effective, cpus=256):
        sizing["effective_slots"] = effective
        sizing["stats_bytes"] = slot_stats_cost_bytes(effective, cpus)

    # ... but the pin stays exact: a seventh key, a missing key, a null or
    # non-object value, an untrimmed or over-wide ceiling, a below-floor
    # count, zero CPUs, a wrong budget, a wrong cost, a slack count that is
    # not the largest fitting one, and an over-budget cost above the floor
    # all fail — as does a lookalike unknown key beside the real one.
    for mutate in (
        lambda doc: doc["evidence"]["slot_sizing"].update(note="trimmed"),
        lambda doc: doc["evidence"]["slot_sizing"].pop("stats_bytes"),
        lambda doc: doc["evidence"].update(slot_sizing=None),
        lambda doc: doc["evidence"].update(slot_sizing=[]),
        lambda doc: doc["evidence"]["slot_sizing"].update(requested_slots=512),
        lambda doc: resize(doc["evidence"]["slot_sizing"], 2112),
        lambda doc: resize(doc["evidence"]["slot_sizing"], 511),
        lambda doc: resize(doc["evidence"]["slot_sizing"], 2113),
        lambda doc: doc["evidence"]["slot_sizing"].update(
            possible_cpus=0, stats_bytes=131072
        ),
        lambda doc: doc["evidence"]["slot_sizing"].update(budget_bytes=67108865),
        lambda doc: doc["evidence"]["slot_sizing"].update(stats_bytes=67072001),
        lambda doc: resize(doc["evidence"]["slot_sizing"], 661),
        lambda doc: resize(doc["evidence"]["slot_sizing"], 700),
    ):
        bad = copy.deepcopy(sized)
        mutate(bad)
        rejected(lambda bad=bad: validate_clean_metrics(bad, {"C_Initialize": 1}))
    lookalike = copy.deepcopy(clean)
    lookalike["evidence"]["slot_sizing_note"] = "trimmed"
    rejected(lambda: validate_clean_metrics(lookalike, {"C_Initialize": 1}))
    print("slot_sizing rides the metrics lane unchanged and pins its shape: OK")
    # Zero-byte snapshot (schema v3 `discovery_retry_classes`): the live
    # four-class breakdown rides the clean metrics lane. The key is
    # informational only: completeness is untouched.
    retried = copy.deepcopy(clean)
    retried["evidence"]["discovery_retry_classes"] = {
        "maps-snapshot": 84,
        "other": 106,
        "process-ended": 14,
        "process-view": 13635,
    }
    validate_clean_metrics(retried, {"C_Initialize": 1})
    require(
        retried["evidence"]["completeness"] == clean["evidence"]["completeness"],
        "discovery_retry_classes alone must not move completeness",
    )
    # ... but the pin stays exact: a present-but-empty object, a null or
    # non-object value, an unknown label, a zero, negative, boolean,
    # oversized, string or null count all fail — as does a lookalike
    # unknown key beside the real one.
    for mutate in (
        lambda doc: doc["evidence"].update(discovery_retry_classes={}),
        lambda doc: doc["evidence"].update(discovery_retry_classes=None),
        lambda doc: doc["evidence"].update(discovery_retry_classes=[]),
        lambda doc: doc["evidence"]["discovery_retry_classes"].update(
            [("bogus-label", 1)]
        ),
        lambda doc: doc["evidence"]["discovery_retry_classes"].update(other=0),
        lambda doc: doc["evidence"]["discovery_retry_classes"].update(other=-1),
        lambda doc: doc["evidence"]["discovery_retry_classes"].update(other=True),
        lambda doc: doc["evidence"]["discovery_retry_classes"].update(other=2**64),
        lambda doc: doc["evidence"]["discovery_retry_classes"].update(other="106"),
        lambda doc: doc["evidence"]["discovery_retry_classes"].update(other=None),
    ):
        bad = copy.deepcopy(retried)
        mutate(bad)
        rejected(lambda bad=bad: validate_clean_metrics(bad, {"C_Initialize": 1}))
    lookalike = copy.deepcopy(clean)
    lookalike["evidence"]["discovery_retry_class"] = {"other": 1}
    rejected(lambda: validate_clean_metrics(lookalike, {"C_Initialize": 1}))
    print("discovery_retry_classes rides the metrics lane unchanged and pins its shape: OK")
    # Retained v2-metrics documents predate the ring cross-check: the
    # historical fixture carries no `ring_accounting` key, and one added
    # back is refused like any other newer base key.
    historical_evidence = copy.deepcopy(clean_evidence)
    historical_evidence.pop("ring_accounting", None)
    # Learned-file first loader (schema v3 `first_loaded_by`): the closed
    # object validates in both arms and rejects extra keys (an injected
    # argv must never ride), both/neither naming, a bad reason, a
    # non-string exe, and a non-u64 load count.
    learned_module = dict(discovery_fixture(("prearm",))[0])
    for good in (
        {"exe": "/usr/bin/pkcs11-tool", "exe_unknown_reason": None, "pre_attach_loads": 1},
        {
            "exe": None,
            "exe_unknown_reason": "loader exe link unreadable",
            "pre_attach_loads": 3,
        },
    ):
        exact_prearm_keys(dict(learned_module, first_loaded_by=good))
    for bad in (
        {
            "exe": "/usr/bin/pkcs11-tool",
            "exe_unknown_reason": None,
            "pre_attach_loads": 1,
            "argv": ["-L"],
        },
        {"exe": "/usr/bin/pkcs11-tool", "exe_unknown_reason": None},
        {
            "exe": "/usr/bin/pkcs11-tool",
            "exe_unknown_reason": "loader exe link unreadable",
            "pre_attach_loads": 1,
        },
        {"exe": None, "exe_unknown_reason": None, "pre_attach_loads": 1},
        {"exe": None, "exe_unknown_reason": "gone", "pre_attach_loads": 1},
        {"exe": 7, "exe_unknown_reason": None, "pre_attach_loads": 1},
        {"exe": "/usr/bin/pkcs11-tool", "exe_unknown_reason": None, "pre_attach_loads": -1},
        {"exe": "/usr/bin/pkcs11-tool", "exe_unknown_reason": None, "pre_attach_loads": "1"},
    ):
        rejected(
            lambda bad=bad: exact_prearm_keys(dict(learned_module, first_loaded_by=bad))
        )
    print("first_loaded_by closed shape validates both arms and rejects extras: OK")
    # First complete attach (additive `first_attached_at_ns` and
    # `first_attach_points`): a replacement attach that failed after an
    # earlier complete attach leaves `attached_at_ns` null while the first
    # attach stays disclosed; the first attach never follows a known
    # current one, and each point's begin never follows its completion.
    attach_module = dict(discovery_fixture(("prearm",))[0])
    points = [
        {"file_offset": 4096, "began_ns": 90, "attached_ns": 100},
        {"file_offset": 8192, "began_ns": None, "attached_ns": 120},
    ]
    for good in (
        {"attached_at_ns": 900, "first_attached_at_ns": 120, "first_attach_points": points},
        {"attached_at_ns": None, "first_attached_at_ns": 120, "first_attach_points": points},
        # An endpoint never attached: no module instant, the points stand.
        {"attached_at_ns": None, "first_attach_points": points},
        # The declared endpoint's own first attach (900) came after the
        # module's undeclared slot on a second identity of the same file
        # at that offset (100): the instant keeps its declared-set meaning
        # above every point. The old equality rule rejected this shape.
        {
            "attached_at_ns": 900,
            "first_attached_at_ns": 900,
            "first_attach_points": [{"file_offset": 4096, "began_ns": 90, "attached_ns": 100}],
        },
        {"attached_at_ns": 900, "first_attached_at_ns": 130, "first_attach_points": points},
    ):
        exact_prearm_keys(dict(attach_module, **good))
    for bad in (
        # The module instant is assembled together with the points: one
        # without the points, or one that a point follows, is a producer
        # bug.
        {"attached_at_ns": None, "first_attached_at_ns": 120},
        {"attached_at_ns": 900, "first_attached_at_ns": 100, "first_attach_points": points},
        {"attached_at_ns": None, "first_attached_at_ns": 119, "first_attach_points": points},
        # Neither the instant nor a point follows a known current attach.
        {"attached_at_ns": 110, "first_attached_at_ns": 120, "first_attach_points": points},
        {"attached_at_ns": 110, "first_attached_at_ns": 110, "first_attach_points": points},
        {"attached_at_ns": 100, "first_attached_at_ns": 120},
        {"first_attached_at_ns": -1},
        {"first_attached_at_ns": None},
        {"first_attach_points": []},
        {"first_attach_points": [{"file_offset": 1, "began_ns": 130, "attached_ns": 120}]},
        {"first_attach_points": [{"file_offset": 1, "attached_ns": 120}]},
        {"first_attach_points": [dict(points[0], pid=7)]},
    ):
        rejected(lambda bad=bad: exact_prearm_keys(dict(attach_module, **bad)))
    print("first attach keys survive a failed replacement and pin their shape: OK")
    # The per-module folded retire count beside `coverage_retired`
    # windows: a u64 (0 when nothing folded), never null, negative,
    # fractional, boolean or a string.
    for good in (0, 4, 2**64 - 1):
        exact_prearm_keys(dict(attach_module, coverage_retired_folded=good))
    for bad in (None, -1, 1.5, True, "4", 2**64):
        rejected(
            lambda bad=bad: exact_prearm_keys(dict(attach_module, coverage_retired_folded=bad))
        )
    print("coverage_retired_folded pins its u64 shape: OK")
    # A record with a `coverage_retired` window must carry the folded
    # count: the producer emits them together, so a window without the
    # key is a dropped disclosure. Other window reasons need no key.
    retired_window = {"start_ns": 100, "end_ns": 200, "reason": "coverage_retired"}
    other_window = {"start_ns": 100, "end_ns": 200, "reason": "late_discovery"}
    exact_prearm_keys(
        dict(attach_module, unobserved_windows=[retired_window], coverage_retired_folded=0)
    )
    exact_prearm_keys(dict(attach_module, unobserved_windows=[other_window]))
    exact_prearm_keys(dict(attach_module))
    rejected(
        lambda: exact_prearm_keys(dict(attach_module, unobserved_windows=[retired_window]))
    )
    rejected(
        lambda: exact_prearm_keys(
            dict(attach_module, unobserved_windows=[other_window, retired_window])
        )
    )
    print("coverage_retired_folded is required beside a coverage_retired window: OK")
    # The always-emitted standard-layout withheld count (ruling
    # 2026-11-11 clause 2): zero and nonzero ride the clean lane
    # without moving completeness, and malformed values are refused
    # for their own shape, not as unexpected keys.
    withheld = copy.deepcopy(clean)
    withheld["evidence"]["unregistered_standard_layout_mechanisms"] = 3
    validate_clean_metrics(withheld, {"C_Initialize": 1})
    require(
        withheld["evidence"]["completeness"] == clean["evidence"]["completeness"],
        "the withheld count alone must not move completeness",
    )
    for bad_value in (-1, True, 2**64, "3", None):
        bad = copy.deepcopy(clean)
        bad["evidence"]["unregistered_standard_layout_mechanisms"] = bad_value
        rejected(lambda bad=bad: validate_clean_metrics(bad, {"C_Initialize": 1}))
    print("unregistered_standard_layout_mechanisms is a bounded informational count: OK")
    historical = document_fixture(
        historical_evidence,
        schema=HISTORICAL_METRICS_SCHEMA,
        mode="metrics",
        privacy="aggregate-only",
    )
    exact_historical_metrics_schema(historical)
    rejected(lambda: exact_metrics_schema(historical))
    retired_sizing = copy.deepcopy(historical)
    retired_sizing["evidence"]["slot_sizing"] = copy.deepcopy(
        sized["evidence"]["slot_sizing"]
    )
    rejected(lambda: exact_historical_metrics_schema(retired_sizing))
    retired_accounting = copy.deepcopy(historical)
    retired_accounting["evidence"]["ring_accounting"] = {}
    rejected(lambda: exact_historical_metrics_schema(retired_accounting))
    print("historical v2-metrics fixture remains closed and non-emitted: OK")
    # Per-ring cross-check accounts: the unknown account ({}), a measured
    # ring, and a live ring with unmeasured remainders are accepted; a
    # foreign ring, a missing counter, a half remainder, a remainder that
    # disagrees with its inputs, and a non-u64 counter are refused.
    exact_ring_accounting({})
    exact_ring_accounting(
        {
            "discovery": {
                "produced": 100,
                "consumed": 90,
                "dropped": 7,
                "still_queued": 3,
                "unexplained": 7,
            },
            "events": {"produced": 200, "consumed": 180, "dropped": 0},
        }
    )
    good = {
        "produced": 100,
        "consumed": 90,
        "dropped": 7,
        "still_queued": 3,
        "unexplained": 7,
    }
    for bad in (
        {"journal": dict(good)},
        {"discovery": {k: v for k, v in good.items() if k != "dropped"}},
        {"discovery": {**good, "extra": 1}},
        {"discovery": {k: v for k, v in good.items() if k != "still_queued"}},
        {"discovery": {**good, "unexplained": 8}},
        {"discovery": {**good, "produced": -1}},
        {"discovery": {**good, "consumed": True}},
    ):
        rejected(lambda bad=bad: exact_ring_accounting(bad))
    print("ring_accounting pins its closed shape and remainder identity: OK")
    # Counting-coverage retirements pair with mid-list causes: the checker
    # mirrors the producer's cause order gate for gate (render.rs
    # Evidence::gap_classes), so the retired-slots cause rides immediately
    # after event_loss, ahead of every later cause.
    retired = copy.deepcopy(clean)
    retired["evidence"].update(
        kept_hooks=["slot 0 keeps its hooks and may still count"],
        event_loss=1,
        coverage_retired_slots=3,
        start_insert_failures=1,
        task_uprobe_link_losses=2,
        completeness="PARTIAL",
        verdict_detail="concrete_gap",
    )
    # The one lost event dropped while the capture loop ran, so the
    # scheduling split still sums to event_loss.
    retired["evidence"]["scheduling"]["capture_event_loss"] = 1
    settle_fixture_verdict(retired)
    require(
        retired["evidence"]["gap_classes"]["observation"]["causes"]
        == [
            "kept_hooks",
            "event_loss",
            "coverage_retired_slots",
            "start_insert_failures",
            "task_uprobe_link_losses",
        ]
        and retired["evidence"]["verdict_detail"] == "concrete_gap",
        "the retired-slots cause must follow event_loss in producer order",
    )
    exact_metrics_schema(retired)
    print("coverage_retired_slots pairs with mid-list causes in producer order: OK")
    halted = copy.deepcopy(clean)
    halted["evidence"]["kernel_control"].update(
        capture_halted=True, owner_poison=["refund_failed"])
    halted["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
    settle_fixture_verdict(halted)
    require(halted["evidence"]["gap_classes"]["observation"]["causes"] == ["kernel_control"]
            and halted["evidence"]["verdict_detail"] == "concrete_gap",
            "a kernel control halt must classify as observation loss")
    exact_metrics_schema(halted)
    for mutate in (
        lambda control: control.update(capture_halted=False),
        lambda control: control.update(owner_poison=["refund_failed", "refund_failed"]),
        lambda control: control.update(owner_poison=["poison 32"]),
        lambda control: control.update(owner_poison=["refund_failed"], capture_halted=1),
        lambda control: control.update(owner_admission_failures=-1),
        lambda control: control.update(root_affiliation_failures=["capacity", "bad_cell"]),
        lambda control: control.pop("identity_unavailable"),
        lambda control: control.update(raw_poison=32),
    ):
        invalid = copy.deepcopy(halted)
        mutate(invalid["evidence"]["kernel_control"])
        rejected(lambda invalid=invalid: exact_metrics_schema(invalid))
    # Fix4 Class B (F1): the budget half of the two-key guard has no
    # sibling cover. Direct exact_kernel_control call, bypassing the
    # entry boundary on purpose: the original refuses while the
    # guard-removed mutant accepts.
    budgeted = copy.deepcopy(halted["evidence"])
    budgeted["kernel_control"] = dict(
        budgeted["kernel_control"], identity_budget_exhausted=1)
    rejected(lambda: exact_kernel_control(budgeted))
    for field, value in (("capture_halted", True), ("owner_admission_failures", 1),
                         ("identity_unavailable", 1),
                         ("root_affiliation_failures", ["capacity"])):
        unflagged = copy.deepcopy(clean)
        unflagged["evidence"]["kernel_control"][field] = value
        if field == "capture_halted":
            unflagged["evidence"]["kernel_control"]["owner_poison"] = ["classifier_failed"]
        unflagged["evidence"].update(completeness="PARTIAL", verdict_detail="clean_but_unproven")
        rejected(lambda unflagged=unflagged: exact_metrics_schema(unflagged))
    budget_only = copy.deepcopy(clean)
    budget_only["evidence"]["kernel_control"]["identity_budget_exhausted"] = True
    settle_fixture_verdict(budget_only)
    exact_metrics_schema(budget_only)
    print("kernel control halt/loss is closed, finite and a concrete gap: OK")
    # DR-K8S-1/2: a nested (or unknown) observer cannot resolve the kernel's
    # PIDs, so its observation is a concrete gap, and the object is closed.
    for observer in ("nested", "unknown"):
        nested = copy.deepcopy(clean)
        nested["evidence"]["pid_namespace"]["observer"] = observer
        settle_fixture_verdict(nested)
        require(nested["evidence"]["gap_classes"]["observation"]["causes"] == ["pid_namespace"]
                and nested["evidence"]["verdict_detail"] == "concrete_gap",
                "a nested observer must classify as observation loss")
        exact_metrics_schema(nested)
        unflagged = copy.deepcopy(clean)
        unflagged["evidence"]["pid_namespace"]["observer"] = observer
        rejected(lambda unflagged=unflagged: exact_metrics_schema(unflagged))
    # M1: an initial observer reading another namespace's /proc.
    foreign = copy.deepcopy(clean)
    foreign["evidence"]["pid_namespace"]["proc_pids"] = "foreign"
    settle_fixture_verdict(foreign)
    require(foreign["evidence"]["gap_classes"]["observation"]["causes"] == ["proc_namespace_mismatch"]
            and foreign["evidence"]["verdict_detail"] == "concrete_gap",
            "a foreign /proc must classify as observation loss")
    exact_metrics_schema(foreign)
    unflagged = copy.deepcopy(clean)
    unflagged["evidence"]["pid_namespace"]["proc_pids"] = "foreign"
    rejected(lambda unflagged=unflagged: exact_metrics_schema(unflagged))
    for mutate in (
        lambda pidns: pidns.update(observer="host"),
        lambda pidns: pidns.update(kernel_pids="observer"),
        lambda pidns: pidns.update(proc_pids="initial"),
        lambda pidns: pidns.pop("proc_pids"),
        lambda pidns: pidns.update(inode=4026531836),
    ):
        invalid = copy.deepcopy(clean)
        mutate(invalid["evidence"]["pid_namespace"])
        rejected(lambda invalid=invalid: exact_metrics_schema(invalid))
    print("pid_namespace is closed and a nested observer is a concrete gap: OK")
    bad_metrics = copy.deepcopy(clean)
    bad_metrics["evidence"]["secret_selection_payload"] = "CANARY"
    rejected(lambda: validate_clean_metrics(bad_metrics, {"C_Initialize": 1}))
    shared = copy.deepcopy(clean)
    shared["evidence"]["skipped"] = [
        {
            "name": DISCOVERY_SUBJECT,
            "reason": SHARED_OVERLAY_UNCERTAINTY,
        }
    ]
    settle_fixture_verdict(shared)
    validate_shared_layer_metrics(shared, {"C_Initialize": 1})
    shared_nested_overlay = copy.deepcopy(shared)
    shared_nested_overlay["evidence"]["discovery"][0]["skipped"] = [
        copy.deepcopy(shared_nested_overlay["evidence"]["skipped"][0])
    ]
    validate_shared_layer_metrics(shared_nested_overlay, {"C_Initialize": 1})
    for mutate in (
        lambda d: d["evidence"].update(skipped=[]),
        lambda d: d["evidence"]["skipped"].append(
            copy.deepcopy(d["evidence"]["skipped"][0])
        ),
        lambda d: d["evidence"]["skipped"][0].update(reason="discovery unavailable"),
        lambda d: d["evidence"].update(event_loss=1),
    ):
        bad = copy.deepcopy(shared)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: validate_shared_layer_metrics(bad, {"C_Initialize": 1}))
    shared_loader = copy.deepcopy(shared)
    shared_loader["evidence"]["skipped"].append(copy.deepcopy(shared["evidence"]["skipped"][0]))
    validate_shared_layer_metrics(shared_loader, {"C_Initialize": 1}, 1, 2)
    rejected(lambda: validate_shared_layer_metrics(shared, {"C_Initialize": 1}, 1, 2))
    rejected(lambda: validate_shared_layer_metrics(shared_loader, {"C_Initialize": 1}, 1, 3))
    rejected(lambda: validate_shared_layer_metrics(shared, {"C_Initialize": 1}, 1, 0))
    shared_loader_mixed = copy.deepcopy(shared_loader)
    shared_loader_mixed["evidence"]["skipped"][1].update(reason="discovery unavailable")
    rejected(lambda: validate_shared_layer_metrics(shared_loader_mixed, {"C_Initialize": 1}, 1, 2))
    print("shared-layer metrics permits exactly the stated bounded overlay uncertainties: OK")
    bad = copy.deepcopy(clean)
    bad["functions"] += function_items([(["unknown"], 1)])
    rejected(lambda: validate_clean_metrics(bad, {"C_Initialize": 1}))
    print("unexpected positive function rejected: OK")
    # GT-2: SoftHSM2's scan table is export-linked, so a withheld name, a
    # heuristic linkage or a partial agreement is a regression, not evidence.
    for mutate in (
        lambda d: d["functions"][0].update(names=["unknown"]),
        lambda d: d["evidence"]["discovery"][0]["tables"][0].update(linkage="heuristic"),
        lambda d: d["evidence"]["discovery"][0]["tables"][0].update(exports_agreeing=67),
        lambda d: d["evidence"]["discovery"][0]["tables"][0].update(exports_agreeing=None),
    ):
        bad = copy.deepcopy(clean)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: validate_clean_metrics(bad, {"C_Initialize": 1}))
    print("scan-only SoftHSM2 names are export-linked and exact: OK")
    bad = copy.deepcopy(clean)
    bad["functions"][0]["calls"] = 3
    rejected(lambda: validate_clean_metrics(bad, {"C_Initialize": 1}))
    print("scan-only per-name exact count required: OK")
    doubled = copy.deepcopy(clean)
    for item in doubled["functions"]:
        item["calls"] *= 2
    validate_clean_metrics(doubled, {"C_Initialize": 1}, 2)
    rejected(lambda: validate_clean_metrics(clean, {"C_Initialize": 1}, 2))
    print("clean metrics multiplier is exact: OK")

    # Lane 02 owns one child; its timing gap lives in loader_discovery alone.
    for pause in ("never", "auto", "always"):
        owned = copy.deepcopy(clean)
        owned["evidence"]["skipped"] = []
        owned["evidence"]["child_still_running"] = False
        owned["evidence"]["run_tree_handed_back"] = 0
        owned["evidence"]["loader_discovery"] = loader_discovery_fixture(
            strategies__debug_state_every_hit=2,
            dlopen_timing__unproven=1,
            initial_set_timing__unproven=1,
            initial_set_capture__none=1,
        )
        if pause != "never":
            owned["evidence"].update(
                pause="sigstop", pause_attempts=1, pause_confirmed=1, pause_partial=0,
                pause_unavailable=0,
            )
        settle_fixture_verdict(owned)
        validate_lane02_owned_run_metrics(owned, {"C_Initialize": 1}, pause)
        for mutate in (
            lambda d: d["evidence"].pop("child_still_running"),
            lambda d: d["evidence"].update(child_still_running="no"),
            lambda d: d["evidence"].update(child_still_running=True),
            lambda d: d["evidence"].pop("run_tree_handed_back"),
            lambda d: d["evidence"].update(run_tree_handed_back="none"),
            lambda d: d["evidence"].update(run_tree_handed_back=-1),
            lambda d: d["evidence"]["skipped"].append(
                {"name": DISCOVERY_SUBJECT, "reason": DISCOVERY_UNAVAILABLE}
            ),
            lambda d: d["evidence"]["skipped"].append(
                {"name": DISCOVERY_SUBJECT, "reason": TABLE_UNAVAILABLE}
            ),
            lambda d: d["evidence"]["loader_discovery"].update(state_read_failures=1),
            lambda d: d["evidence"]["discovery"][0].update(loader_pid=7),
            lambda d: d["functions"].__setitem__(0, function_items(
                [(["C_GetFunctionList"], 2)]
            )[0]),
        ):
            bad = copy.deepcopy(owned)
            mutate(bad)
            settle_fixture_verdict(bad)
            rejected(
                lambda bad=bad, pause=pause: validate_lane02_owned_run_metrics(
                    bad, {"C_Initialize": 1}, pause
                )
            )
        bad = copy.deepcopy(owned)
        if pause == "never":
            bad["evidence"].update(pause="sigstop", pause_attempts=1, pause_confirmed=1)
        else:
            bad["evidence"].update(pause="none", pause_attempts=0, pause_confirmed=0)
        rejected(
            lambda bad=bad, pause=pause: validate_lane02_owned_run_metrics(
                bad, {"C_Initialize": 1}, pause
            )
        )
        # pause_unavailable is part of the closed pause tuple in both
        # branches: a lattice-consistent unavailable attempt is still not
        # an exact Lane02 owned run.
        unavail = copy.deepcopy(owned)
        unavail["evidence"].update(
            pause="partial", pause_attempts=1, pause_confirmed=0,
            pause_partial=0, pause_unavailable=1,
        )
        settle_fixture_verdict(unavail)
        rejected(
            lambda unavail=unavail, pause=pause: validate_lane02_owned_run_metrics(
                unavail, {"C_Initialize": 1}, pause
            )
        )
        rejected(
            lambda owned=owned, pause=pause: validate_lane02_owned_run_metrics(
                owned, {"C_Initialize": 2}, pause
            )
        )
        zero_loader = copy.deepcopy(owned)
        zero_loader["evidence"]["loader_discovery"] = loader_discovery_fixture()
        rejected(
            lambda zero_loader=zero_loader, pause=pause: validate_lane02_owned_run_metrics(
                zero_loader, {"C_Initialize": 1}, pause
            )
        )
        # A confirmed pause may protect both contexts; `never` never can.
        guarded = copy.deepcopy(owned)
        guarded["evidence"]["loader_discovery"] = loader_discovery_fixture(
            strategies__debug_state_every_hit=2,
            dlopen_timing__pause_protected=1,
            initial_set_timing__pause_protected=1,
            initial_set_capture__pause_protected=1,
        )
        settle_fixture_verdict(guarded)
        if pause == "never":
            rejected(
                lambda guarded=guarded: validate_lane02_owned_run_metrics(
                    guarded, {"C_Initialize": 1}, "never"
                )
            )
        else:
            validate_lane02_owned_run_metrics(guarded, {"C_Initialize": 1}, pause)
            mismatched = copy.deepcopy(guarded)
            mismatched["evidence"]["loader_discovery"]["initial_set_capture"] = {
                "eligible": 0,
                "none": 1,
                "pause_protected": 0,
            }
            settle_fixture_verdict(mismatched)
            rejected(
                lambda mismatched=mismatched, pause=pause: validate_lane02_owned_run_metrics(
                    mismatched, {"C_Initialize": 1}, pause
                )
            )
    print("lane02 owned-run metrics self-test: OK")

    # fa0cbb9: an armed loader that never fired (hits 0) leaves no observation
    # gap even with unproven dlopen timing; one load makes the same timing a gap,
    # and an unbound context stays a gap on its own.
    armed = loader_discovery_fixture(
        strategies__debug_state_every_hit=1, dlopen_timing__unproven=1
    )
    require(loader_discovery_complete(armed), "an armed, never-fired loader is a gap")
    require(
        not loader_discovery_complete(armed | {"hits": 1}),
        "a load with unproven dlopen timing is not a gap",
    )
    require(
        not loader_discovery_complete(
            loader_discovery_fixture(strategies__unavailable=1)
        ),
        "an unbound loader context is not a gap",
    )
    print("armed loader with zero hits is not an observation gap: OK")

    # A lane whose target maps the provider only after attach: the manifest is
    # the sole source and is reported uncorroborated. The scanned expectation
    # must reject it, and the manifest-only expectation must reject a scan.
    manifest_only_evidence = evidence_fixture(LEGACY_SURFACES, sources=("manifest",))
    manifest_only_evidence.update(
        table_entries=68, slots=68, attached_probes=136, discovery_uncorroborated=1
    )
    manifest_only = document_fixture(
        manifest_only_evidence,
        schema=METRICS_SCHEMA,
        mode="metrics",
        privacy="aggregate-only",
    )
    manifest_only["functions"] = function_items(
        [(["C_GetFunctionList"], 1), (["C_Initialize"], 1)]
    )
    lane13 = copy.deepcopy(manifest_only)
    settle_fixture_verdict(lane13)
    validate_lane13_knative_metrics(lane13, {"C_Initialize": 1})
    for mutate in (
        lambda d: d["evidence"]["skipped"].append(
            {"name": DISCOVERY_SUBJECT, "reason": SHARED_OVERLAY_UNCERTAINTY}
        ),
        lambda d: d["evidence"]["skipped"].append(
            {"name": "renamed discovery subject", "reason": SHARED_OVERLAY_UNCERTAINTY}
        ),
        lambda d: d["evidence"]["skipped"].append(
            {"name": DISCOVERY_SUBJECT, "reason": TABLE_UNAVAILABLE}
        ),
        lambda d: d["evidence"]["skipped"].append(
            {"name": DISCOVERY_SUBJECT, "reason": DISCOVERY_UNAVAILABLE}
        ),
        lambda d: d["evidence"]["skipped"].extend(
            [
                {"name": DISCOVERY_SUBJECT, "reason": SHARED_OVERLAY_UNCERTAINTY},
                {"name": DISCOVERY_SUBJECT, "reason": DISCOVERY_UNAVAILABLE},
            ]
        ),
        lambda d: d["evidence"]["discovery"][0].update(
            skipped=[{"name": "C_Initialize", "reason": ENTRY_UNAVAILABLE}]
        ),
        lambda d: d["evidence"]["discovery"][0].update(
            skipped=[{"name": "/private/provider/path", "reason": "raw internal error chain"}]
        ),
        lambda d: d["evidence"]["discovery"][0].update(
            skipped=[
                {"name": DISCOVERY_SUBJECT, "reason": SHARED_OVERLAY_UNCERTAINTY}
            ]
        ),
        lambda d: d["evidence"]["discovery"][0]["objects"][0].update(sources=["scan"]),
        lambda d: d["evidence"]["surfaces"][0].update(
            source="scan-derived arbitrary label"
        ),
        lambda d: d["evidence"].update(event_loss=1),
        lambda d: d["evidence"].update(event_loss=False),
        lambda d: d["evidence"].update(scan_unavailable="ptrace"),
        lambda d: d["evidence"].update(discovery_uncorroborated=0),
        lambda d: d["evidence"].update(discovery_uncorroborated=2),
        lambda d: d["evidence"].update(discovery_uncorroborated=True),
        lambda d: d["evidence"].pop("discovery_uncorroborated"),
        lambda d: d["evidence"].update(slots=67),
        lambda d: d["evidence"].update(vendor_interfaces=False),
        lambda d: d["evidence"].update(in_flight_at_end=False),
        lambda d: d["functions"][1].update(calls=2),
        lambda d: d["functions"][1].update(calls=True),
        lambda d: d["functions"][1].update(
            names=["C_Initialize", "C_Initialize"], aliased=True
        ),
        lambda d: d["evidence"]["discovery"][0].update(build_id=7),
        lambda d: d["capture"]["modules"][0].update(build_id=7),
        lambda d: d["evidence"]["discovery"][0]["objects"][0].update(build_id="a"),
        lambda d: d["evidence"]["discovery"][0]["objects"][0].pop("build_id"),
        lambda d: d["capture"]["modules"][0].update(build_id="AABB"),
        lambda d: d.update(schema="p11scope/observed-profile/v2"),
        lambda d: d["capture"].update(mode="profile"),
        lambda d: d["capture"].update(privacy_mode="allowlisted"),
    ):
        bad = copy.deepcopy(lane13)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: validate_lane13_knative_metrics(bad, {"C_Initialize": 1}))
    corroborated_evidence = evidence_fixture(
        LEGACY_SURFACES + LEGACY_SURFACES, sources=("scan", "manifest")
    )
    corroborated_evidence["surfaces"][0]["source"] = "/opt/p11.so table 2.40"
    corroborated_evidence["surfaces"][1]["source"] = "legacy_function_list"
    corroborated_evidence.update(table_entries=68, slots=68, attached_probes=136)
    corroborated = document_fixture(
        corroborated_evidence,
        schema=METRICS_SCHEMA,
        mode="metrics",
        privacy="aggregate-only",
    )
    corroborated["functions"] = function_items(
        [(["C_GetFunctionList"], 1), (["C_Initialize"], 1)]
    )
    for wrong_discovery in (clean, corroborated):
        bad = copy.deepcopy(wrong_discovery)
        bad["evidence"]["skipped"] = [
            {"name": DISCOVERY_SUBJECT, "reason": SHARED_OVERLAY_UNCERTAINTY}
        ]
        rejected(lambda bad=bad: validate_lane13_knative_metrics(bad, {"C_Initialize": 1}))
    print("lane13 manifest-only shared overlay is exact: OK")
    print("lane13 rejects widened skips, discovery, modes, and concrete gaps: OK")
    print("lane13 rejects nested skips, provenance, malformed scalars, and aliases: OK")
    print("lane13 rejects nested overlays and malformed build IDs: OK")
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "observed.json"
        expected = Path(directory) / "expected.txt"
        output.write_text(json.dumps(lane13), encoding="utf-8")
        expected.write_text("C_Initialize 1\n", encoding="utf-8")
        main(["lane13-knative-metrics", str(output), str(expected)])
        rejected(
            lambda: main(
                ["lane13-knative-metrics", str(output), str(expected), "2"]
            )
        )
    print("lane13 rejects a multiplier argument: OK")
    documents = {
        "scan": clean,
        "corroborated": corroborated,
        "manifest-only": manifest_only,
    }
    require(
        semantic_join_eligible(
            manifest_only["functions"][0],
            manifest_only["evidence"]["discovery"][0],
            has_manifest_object_fallback=False,
        ),
        "explicit manifest attestation must be eligible",
    )
    require(
        semantic_join_eligible(
            corroborated["functions"][0],
            corroborated["evidence"]["discovery"][0],
            has_manifest_object_fallback=False,
        ),
        "exact agreed scan+manifest must be eligible",
    )
    # Controller ruling 00:20 (v0.7.1): joins follow the mechanisms
    # ruling — the export-verified scan-only table is joinable, while a
    # scan-only table without layout evidence stays ineligible.
    require(
        semantic_join_eligible(
            clean["functions"][0],
            clean["evidence"]["discovery"][0],
            has_manifest_object_fallback=False,
        ),
        "layout-evidenced scan-only function is semantic-joinable",
    )
    bare_scan = copy.deepcopy(clean)
    bare_scan["evidence"]["discovery"][0]["tables"][0].update(
        linkage="heuristic", exports_agreeing=0
    )
    rejected(
        lambda: require(
            semantic_join_eligible(
                bare_scan["functions"][0],
                bare_scan["evidence"]["discovery"][0],
                has_manifest_object_fallback=False,
            ),
            "scan-only function without layout evidence is not semantic-joinable",
        )
    )
    conflict = copy.deepcopy(corroborated)
    conflict["evidence"]["discovery"][0]["corroboration"] = ["conflict"]
    conflict["evidence"]["discovery_conflicts"] = 1
    exact_capture_modules(conflict)
    rejected(
        lambda: require(
            semantic_join_eligible(
                conflict["functions"][0],
                conflict["evidence"]["discovery"][0],
                has_manifest_object_fallback=False,
            ),
            "conflict function is not semantic-joinable",
        )
    )
    aliased = copy.deepcopy(manifest_only)
    aliased["functions"][0]["aliased"] = True
    rejected(
        lambda: require(
            semantic_join_eligible(
                aliased["functions"][0],
                aliased["evidence"]["discovery"][0],
                has_manifest_object_fallback=False,
            ),
            "aliased function is not semantic-joinable",
        )
    )
    forged_alias = copy.deepcopy(manifest_only)
    forged_alias["functions"][0]["names"].append("C_Alias")
    rejected(lambda: exact_capture_modules(forged_alias))
    unattributed = copy.deepcopy(manifest_only)
    unattributed["functions"][0].update(module=None, module_ambiguous=True)
    rejected(
        lambda: require(
            semantic_join_eligible(
                unattributed["functions"][0],
                unattributed["evidence"]["discovery"][0],
                has_manifest_object_fallback=False,
            ),
            "unattributed function is not semantic-joinable",
        )
    )
    print("semantic join eligibility is exact and conservative: OK")
    # Review answer (c): every row carries its exact target and ordinals.
    identified = copy.deepcopy(clean)
    identified["functions"][0]["ordinals"] = [
        {"table_file_offset": 0x100, "ordinal": 43},
        {"table_file_offset": 0x100, "ordinal": 44},
    ]
    identified["functions"][1]["target"]["object"] = None
    exact_capture_modules(identified)
    for mutate in (
        lambda d: d["functions"][0].pop("target"),
        lambda d: d["functions"][0].pop("ordinals"),
        lambda d: d["functions"][0]["target"].update(file_offset=-1),
        lambda d: d["functions"][0]["target"].update(slot=3),
        lambda d: d["functions"][0]["target"]["object"].update(path="/opt/p11.so"),
        lambda d: d["functions"][0]["ordinals"].reverse(),
        lambda d: d["functions"][0]["ordinals"].append(
            dict(d["functions"][0]["ordinals"][0])
        ),
        lambda d: d["functions"][0]["ordinals"][0].update(ordinal=104),
        lambda d: d["functions"][0]["ordinals"][0].update(ordinal=True),
        lambda d: d["functions"][0]["ordinals"][0].update(name="C_Sign"),
    ):
        bad = copy.deepcopy(identified)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_capture_modules(bad))
    print("function rows carry an exact target and sorted unique ordinals: OK")
    # A learned note's minimal row: no digest (never an invented one),
    # covered by the named minimal-row gap on its prearm discovery row
    # and mirrored at top level. A digest-less row with no gap, with
    # the wrong gap, covered only by the unjoined-note reason (which
    # keeps its pin's digest), or on a non-prearm row stays rejected —
    # as does a minimal row whose gap never reaches top level.
    def minimal_row_doc(reason, *, sources=("prearm",), mirror=True):
        document = copy.deepcopy(clean)
        rows = discovery_fixture(sources)
        row = rows[0]
        row.update(path="unknown", sha256=None, build_id=None)
        if reason is not None:
            gap = {"name": LEARNED_SKIP_SUBJECT, "reason": reason}
            row["skipped"] = [gap]
            if mirror:
                document["evidence"]["skipped"].append(copy.deepcopy(gap))
        document["evidence"]["discovery"] = rows
        sync_discovery_counts(document)
        document["capture"]["modules"] = [
            {key: row[key] for key in ("path", "dev", "ino", "sha256", "build_id")}
        ]
        for item in document["functions"]:
            item.update(module=None, module_ambiguous=False, module_unresolved=True)
        return settle_fixture_verdict(document)

    for reason in (LEARNED_NOTE_AMBIGUOUS_REASON, LEARNED_NOTE_UNPINNED_REASON):
        exact_capture_modules(minimal_row_doc(reason))
    bad_minimal = [
        (minimal_row_doc(None),
         "digest-less module row without a minimal-row gap"),
        (minimal_row_doc(LEARNED_UNJOINED_REASON),
         "digest-less module row without a minimal-row gap"),
        (minimal_row_doc(LEARNED_FIRST_RUN_REASON),
         "digest-less module row without a minimal-row gap"),
        (minimal_row_doc(LEARNED_NOTE_AMBIGUOUS_REASON, sources=("scan",)),
         "digest-less non-prearm module row"),
        (minimal_row_doc(LEARNED_NOTE_AMBIGUOUS_REASON, mirror=False),
         "module skip is absent from top-level evidence"),
    ]
    for bad, pattern in bad_minimal:
        # Each negative pins its intended refusal reason: counts are
        # coherent by sync_discovery_counts, so a failure here names
        # the missing/wrong/unmirrored gap — never the count.
        try:
            exact_capture_modules(bad)
        except AssertionError as error:
            assert pattern in str(error), error
        else:
            raise AssertionError("mutated fixture was accepted")
    # The gap covers only the missing digest: device, inode and build
    # id stay exact on both lists, and a digest-less module with no
    # discovery row to cover it stays rejected.
    def corrupt_minimal_row(**overrides):
        document = minimal_row_doc(LEARNED_NOTE_AMBIGUOUS_REASON)
        row = document["evidence"]["discovery"][0]
        module = document["capture"]["modules"][0]
        for key, value in overrides.items():
            row[key] = value
            module[key] = value
        return settle_fixture_verdict(document)

    for bad in (
        corrupt_minimal_row(dev=[8]),
        corrupt_minimal_row(ino=0),
        corrupt_minimal_row(build_id="zz"),
    ):
        rejected(lambda bad=bad: exact_capture_modules(bad))
    unkeyed = minimal_row_doc(LEARNED_NOTE_AMBIGUOUS_REASON)
    del unkeyed["evidence"]["discovery"][0]["build_id"]
    del unkeyed["capture"]["modules"][0]["build_id"]
    rejected(lambda: exact_capture_modules(unkeyed))
    long_modules = minimal_row_doc(LEARNED_NOTE_AMBIGUOUS_REASON)
    long_modules["capture"]["modules"].append(
        {
            "path": "unknown",
            "dev": [8, 1],
            "ino": 4243,
            "sha256": None,
            "build_id": None,
        }
    )
    rejected(lambda: exact_capture_modules(long_modules))
    print("learned-note minimal rows carry their named gap, never a digest: OK")
    # Review answer (a) / F-1: the oracle recomputes the verdict from the
    # counters and refuses a document whose classes or detail disagree.
    def verdict_doc(**counters):
        document = copy.deepcopy(clean)
        document["evidence"].update(counters)
        return settle_fixture_verdict(document)

    attributed = verdict_doc(semantic_unverified_slots=68)
    exact_metrics_schema(attributed)
    require(
        attributed["evidence"]["verdict_detail"] == "attribution_only"
        and attributed["evidence"]["gap_classes"]["attribution"]["causes"]
        == ["semantic_unverified_slots"]
        and attributed["evidence"]["gap_classes"]["observation"]["status"] == "exact"
        and attributed["evidence"]["gap_classes"]["semantics"]["status"] == "not_applicable",
        f"names-only withholding is attribution_only: {attributed['evidence']['gap_classes']}",
    )
    lossy = verdict_doc(unmatched_returns=1)
    exact_metrics_schema(lossy)
    require(lossy["evidence"]["verdict_detail"] == "concrete_gap", lossy["evidence"])
    null_only = verdict_doc(skipped=[{"name": "C_GetFunctionStatus", "reason": "null pointer"}])
    exact_metrics_schema(null_only)
    require(
        null_only["evidence"]["gap_classes"]["observation"]["causes"] == [],
        "a NULL table entry cannot be called, so it is never an observation loss",
    )
    unreadable = verdict_doc(skipped=[{"name": "C_Sign", "reason": ENTRY_UNAVAILABLE}])
    require(
        unreadable["evidence"]["gap_classes"]["observation"]["causes"] == ["skipped"],
        unreadable["evidence"]["gap_classes"],
    )
    for reason in (
        "static probe coverage gap incomplete",
        "static probes detached and exact pairs reattached",
    ):
        physical_gap = verdict_doc(skipped=[{"name": DISCOVERY_SUBJECT, "reason": reason}])
        exact_metrics_schema(physical_gap)
        require(discovery_skips(physical_gap["evidence"]) == physical_gap["evidence"]["skipped"],
                "the static category is a finite discovery-level skip")
        require(
            physical_gap["evidence"]["completeness"] == "PARTIAL"
            and physical_gap["evidence"]["verdict_detail"] == "concrete_gap"
            and physical_gap["evidence"]["gap_classes"]["observation"]
            == {"status": "lossy", "causes": ["skipped"]}
            and physical_gap["evidence"]["unprotected_live_windows"] == 0
            and physical_gap["evidence"]["attach_gap_ms"] is None,
            "a fixed physical category retains loss without inventing a loader window or duration",
        )
        for name, invalid_reason in (
            ("C_Initialize", reason),
            ("unknown", reason),
            ("physical static probe gap", reason),
            (DISCOVERY_SUBJECT, reason + " private sentinel"),
            (DISCOVERY_SUBJECT, reason.upper()),
        ):
            invalid = verdict_doc(skipped=[{"name": name, "reason": invalid_reason}])
            rejected(lambda invalid=invalid: bounded_skip(invalid["evidence"]["skipped"][0]))
    print("fixed static-gap categories retain observation loss and finite privacy: OK")
    open_calls = verdict_doc(in_flight_at_end=2)
    require(
        open_calls["evidence"]["gap_classes"]["observation"]["causes"] == ["in_flight_at_end"]
        and open_calls["evidence"]["gap_classes"]["open_calls"] == 2,
        "open calls stay an observation gap until unpaired entries are separable (F-9)",
    )
    display_drops = copy.deepcopy(clean)
    display_drops["evidence"]["scheduling"]["sink_dropped_bytes"] = 5
    settle_fixture_verdict(display_drops)
    require(
        display_drops["evidence"]["gap_classes"]["observation"]["causes"] == [],
        "stdout display drops are no observation loss when stdout is not the data sink",
    )
    data_drops = copy.deepcopy(display_drops)
    data_drops["evidence"]["gap_classes"]["stdout_data_sink"] = True
    settle_fixture_verdict(data_drops)
    require(
        data_drops["evidence"]["gap_classes"]["observation"]["causes"]
        == ["scheduling.sink_dropped_bytes"],
        data_drops["evidence"]["gap_classes"],
    )
    deferred = copy.deepcopy(clean)
    deferred["evidence"]["scheduling"]["discovery_deferrals"] = 3
    settle_fixture_verdict(deferred)
    require(
        deferred["evidence"]["gap_classes"]["observation"]["causes"] == [],
        "frame-budget deferrals are scheduling evidence, never an observation loss",
    )
    validate_clean_metrics(deferred, {"C_Initialize": 1})
    for document, mutate in (
        (lossy, lambda d: d["evidence"].update(verdict_detail="clean_but_unproven")),
        (lossy, lambda d: d["evidence"].update(verdict_detail="attribution_only")),
        (lossy, lambda d: d["evidence"]["gap_classes"]["observation"].update(causes=[])),
        (lossy, lambda d: d["evidence"]["gap_classes"]["observation"].update(status="exact")),
        (attributed, lambda d: d["evidence"].update(verdict_detail="concrete_gap")),
        (attributed, lambda d: d["evidence"].update(verdict_detail="clean_but_unproven")),
        (attributed, lambda d: d["evidence"].update(semantic_unverified_slots=0)),
        (attributed, lambda d: d["evidence"]["gap_classes"].update(extra=1)),
        (attributed, lambda d: d["evidence"]["gap_classes"].pop("settlement")),
        (attributed, lambda d: d["evidence"].pop("gap_classes")),
        (attributed, lambda d: d["evidence"].update(unprotected_live_windows=-1)),
        (open_calls, lambda d: d["evidence"]["gap_classes"].update(open_calls=0)),
        (data_drops, lambda d: d["evidence"]["gap_classes"].update(stdout_data_sink=False)),
        (null_only, lambda d: d["evidence"]["skipped"][0].update(reason=ENTRY_UNAVAILABLE)),
    ):
        bad = copy.deepcopy(document)
        mutate(bad)
        rejected(lambda bad=bad: exact_metrics_schema(bad))
    print("verdict_detail and gap_classes are recomputed from the counters: OK")
    for discovery, document in documents.items():
        validate_clean_metrics(document, {"C_Initialize": 1}, discovery=discovery)
        for other in documents:
            if other == discovery:
                continue
            rejected(
                lambda d=document, o=other: validate_clean_metrics(
                    d, {"C_Initialize": 1}, discovery=o
                )
            )
    print("clean metrics discovery source is exact in all three lanes: OK")
    duplicate_manifest_surface = copy.deepcopy(corroborated)
    duplicate_manifest_surface["evidence"]["surfaces"][0]["source"] = (
        "legacy_function_list"
    )
    rejected(
        lambda: validate_clean_metrics(
            duplicate_manifest_surface,
            {"C_Initialize": 1},
            discovery="corroborated",
        )
    )
    print("corroborated clean metrics requires one surface per source: OK")

    proxy = copy.deepcopy(clean)
    soft_path = "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"
    proxy["capture"]["modules"][0]["path"] = soft_path
    proxy["evidence"]["discovery"][0]["path"] = soft_path
    proxy["evidence"]["discovery"][0]["objects"][0]["path"] = soft_path
    proxy_id = {key: PROXY_MODULE_FIXTURE[key] for key in ("dev", "ino", "sha256")}
    soft_id = {key: MODULE_FIXTURE[key] for key in ("dev", "ino", "sha256")}
    proxy["capture"]["modules"].append(dict(PROXY_MODULE_FIXTURE))
    proxy["evidence"]["discovery"].append(
        dict(
            PROXY_MODULE_FIXTURE,
            objects=[
                dict(
                    PROXY_MODULE_FIXTURE,
                    identity_source="mountinfo",
                    note=None,
                    sources=["scan"],
                )
            ],
            sources=["scan"],
            corroborated=False,
            corroboration=["single_source"],
            tables=[
                {
                    "version": [3, 2],
                    "entries": (
                        SHORT_PREFIX_SLOTS
                        if index < PROXY_PREFIX_TABLES
                        else PROXY_TABLE_ENTRIES
                    ),
                    "source": "scan",
                    "file_offset": 0x2000 + index * 840,
                    "linkage": "heuristic",
                    "exports_agreeing": 0,
                }
                for index in range(PROXY_TABLES)
            ],
            interfaces=0,
            skipped=[],
        )
    )
    # The proxy module's decode survives prefix admission, so the capture
    # keeps its surfaces and counts their entries on top of the attached 68:
    # the backend's whole table, the spilled templates' full layouts, and
    # the attached leading templates' short-accepted prefixes.
    proxy["evidence"]["surfaces"][0]["source"] = f"{soft_path} table 2.40"
    proxy["evidence"]["surfaces"][0]["walk"] = "known_prefix"
    proxy["evidence"]["surfaces"] += [
        {
            "walk": "full",
            "functions": PROXY_TABLE_ENTRIES,
            "acquisition": "ok",
            "source": f"{PROXY_MODULE_FIXTURE['path']} table 3.2",
        }
        for _ in range(PROXY_SPILL)
    ] + [
        {
            "walk": "known_prefix",
            "functions": SHORT_PREFIX_SLOTS,
            "acquisition": "ok",
            "source": f"{PROXY_MODULE_FIXTURE['path']} table 3.2",
        }
        for _ in range(PROXY_PREFIX_TABLES)
    ]
    proxy["evidence"].update(
        table_entries=68 + PROXY_DECODED_ENTRIES,
        slots=68 + PROXY_PREFIX_SLOTS,
        attached_probes=2 * (68 + PROXY_PREFIX_SLOTS),
        discovery_uncorroborated_candidates=PROXY_SPILL,
        skipped=[],
        semantic_unverified_slots=68 + PROXY_PREFIX_SLOTS,
    )
    soft_names = [[f"C_Fixture{index:02d}"] for index in range(68)]
    proxy["functions"] = function_items(
        [(soft_names[0], 1)] + [(names, 0) for names in soft_names[1:]]
    ) + function_items(
        [(["unknown"], 1)] + [(["unknown"], 0)] * (PROXY_PREFIX_SLOTS - 1),
        identity=proxy_id,
    )
    # The late-start proxy always carries its prefix record (I2: a bare
    # capture with no record is refused below).
    proxy["evidence"]["modules_skipped"] = [
        {
            "name": PROXY_MODULE_FIXTURE["path"],
            "reason": proxy_prefix_reason(PROXY_PREFIX_TABLES),
        }
    ]
    settle_fixture_verdict(proxy)
    require(
        proxy["evidence"]["verdict_detail"] == "concrete_gap",
        proxy["evidence"]["verdict_detail"],
    )
    validate_proxy_capacity_fallback(proxy, module_path=soft_path)
    # Installed-build variance the lane accepts: SoftHSM2 3.2 tables, a
    # fully-walked SoftHSM2 surface, and ambient discovery races.
    soft32 = copy.deepcopy(proxy)
    soft32["evidence"]["discovery"][0]["tables"][0]["version"] = [3, 2]
    # The 3.2 table's surface carries the 3.2 label, like the 2.40 one does.
    soft32["evidence"]["surfaces"][0]["source"] = f"{soft_path} table 3.2"
    validate_proxy_capacity_fallback(soft32, module_path=soft_path)
    softfull = copy.deepcopy(proxy)
    softfull["evidence"]["surfaces"][0]["walk"] = "full"
    validate_proxy_capacity_fallback(softfull, module_path=soft_path)
    ambient = copy.deepcopy(proxy)
    ambient["evidence"]["skipped"] = [
        {"name": "discovery subject", "reason": "discovery unavailable"}
    ] * 2
    settle_fixture_verdict(ambient)
    validate_proxy_capacity_fallback(ambient, module_path=soft_path)
    # DR-RETRO-C6-2: completeness is derived, not a literal. Behind a proven
    # stop-gate drain the lane stays PARTIAL concrete_gap — the proven
    # settlement never launders observation loss — so COMPLETE there is
    # refused, and so is a document that attested any slot's semantics.
    proven_proxy = copy.deepcopy(proxy)
    proven_proxy["evidence"].update(
        drain_proven=True,
        stop_quiescence={"state": "proven", "post_q_events": False, "post_q_discovery": False},
    )
    settle_fixture_verdict(proven_proxy)
    require(proven_proxy["evidence"]["verdict_detail"] == "concrete_gap",
            proven_proxy["evidence"]["verdict_detail"])
    require(proven_proxy["evidence"]["gap_classes"]["settlement"] == "proven",
            proven_proxy["evidence"]["gap_classes"])
    validate_proxy_capacity_fallback(proven_proxy, module_path=soft_path)
    for mutate in (
        lambda d: d["evidence"].update(completeness="COMPLETE"),
        lambda d: d["evidence"].update(semantic_unverified_slots=PROXY_PREFIX_SLOTS),
    ):
        bad = copy.deepcopy(proven_proxy)
        mutate(bad)
        if bad["evidence"]["completeness"] != "COMPLETE":
            settle_fixture_verdict(bad)
        rejected(lambda bad=bad: validate_proxy_capacity_fallback(bad, module_path=soft_path))
    # Confusion repros (fix4 Devin-1/2, F4/F5): bool/float where the proxy
    # lane expects ints. Each accepted end-to-end before the typed
    # boundary (Counter membership, isinstance+arithmetic erasure,
    # module-ref equality); refused now.
    def soft_surface(document):
        return next(
            surface for surface in document["evidence"]["surfaces"]
            if surface["functions"] == 68
            and surface["source"].startswith(f"{soft_path} ")
        )

    def calls_row(document, calls):
        return next(
            item for item in document["functions"] if item["calls"] == calls
        )

    for mutate in (
        lambda d: soft_surface(d).update(functions=68.0),
        lambda d: calls_row(d, 1).update(calls=True),
        lambda d: calls_row(d, 0).update(calls=False),
        lambda d: calls_row(d, 1)["module"].update(dev=[8, True]),
        lambda d: calls_row(d, 1)["module"].update(ino=4242.0),
    ):
        bad = copy.deepcopy(proxy)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(
            lambda bad=bad: validate_proxy_capacity_fallback(
                bad, module_path=soft_path)
        )
    # DR-RETRO-PROXY-1 (first-plan prefix): the live lane records the
    # late-start proxy's heuristic prefix in modules_skipped. That record,
    # for the proxy path only, is accepted and forces PARTIAL; an
    # admitted-growth record, a whole-module refusal, a record for
    # SoftHSM2, or COMPLETE beside the record is refused (I2).
    prefix_reason = proxy_prefix_reason(PROXY_PREFIX_TABLES)
    growth_reason = (
        "admitted module needs 5406 more; only 2112 attach slots are available; 1498 are in use "
        "(1498 active, 0 retired) - 5406 endpoints not attached; kept its 1430 attached endpoints"
    )
    proxy_path = PROXY_MODULE_FIXTURE["path"]
    grown = copy.deepcopy(proven_proxy)
    grown["evidence"]["modules_skipped"] = [{"name": proxy_path, "reason": prefix_reason}]
    settle_fixture_verdict(grown)
    require(grown["evidence"]["verdict_detail"] == "concrete_gap", grown["evidence"]["verdict_detail"])
    validate_proxy_capacity_fallback(grown, module_path=soft_path)
    for skip in (
        # A growth record is never the proxy's shape under first-plan
        # admission; a whole-module refusal, a record for SoftHSM2, a
        # record whose (N, M) contradicts the decoded tables, and a
        # malformed record are refused alike.
        {"name": proxy_path, "reason": growth_reason},
        {"name": proxy_path, "reason": growth_reason.removeprefix("admitted ")},
        {"name": soft_path, "reason": prefix_reason},
        {"name": proxy_path, "reason": "stale shape"},
        # An N+1 claim contradicts the decoded tables (only N short-accept),
        # an underfilled N-1 claim contradicts them the other way, and a
        # wrong total contradicts the decoded table count.
        {
            "name": proxy_path,
            "reason": proxy_prefix_reason(PROXY_PREFIX_TABLES + 1),
        },
        {
            "name": proxy_path,
            "reason": proxy_prefix_reason(PROXY_PREFIX_TABLES - 1),
        },
        {
            "name": proxy_path,
            "reason": proxy_prefix_reason(PROXY_PREFIX_TABLES, PROXY_TABLES - 3),
        },
    ):
        bad = copy.deepcopy(grown)
        bad["evidence"]["modules_skipped"] = [skip]
        rejected(lambda bad=bad: validate_proxy_capacity_fallback(bad, module_path=soft_path))
    twice = copy.deepcopy(grown)
    twice["evidence"]["modules_skipped"] *= 2
    rejected(lambda: validate_proxy_capacity_fallback(twice, module_path=soft_path))
    claimed = copy.deepcopy(grown)
    claimed["evidence"]["completeness"] = "COMPLETE"
    rejected(lambda: exact_prefix_skips(claimed["evidence"], proxy_path))
    rejected(lambda: exact_prefix_skips(grown["evidence"], None))
    # The unhooked-functions row stands beside the record of the same module
    # only: not alone, not for another file, not twice, no other such text.
    unhooked = {"name": proxy_path,
                "reason": "calls may be missing: 3 of its functions could not be hooked"}
    beside = copy.deepcopy(grown)
    beside["evidence"]["modules_skipped"].append(unhooked)
    exact_prefix_skips(beside["evidence"], proxy_path)
    for rows in (
        [unhooked],
        [*grown["evidence"]["modules_skipped"], {**unhooked, "name": soft_path}],
        [*beside["evidence"]["modules_skipped"], unhooked],
        [*grown["evidence"]["modules_skipped"],
         {**unhooked, "reason": "calls may be missing: its function table was not identified"}],
    ):
        bad = copy.deepcopy(grown)
        bad["evidence"]["modules_skipped"] = rows
        rejected(lambda bad=bad: exact_prefix_skips(bad["evidence"], proxy_path))
    print("proxy lane accepts only its prefix record, always PARTIAL: OK")
    # The lane pins its own module by exact path, so a capture that attached
    # some other SoftHSM2 build is not this lane's evidence.
    rejected(
        lambda: validate_proxy_capacity_fallback(
            proxy, module_path="/opt/softhsm/libsofthsm2.so"
        )
    )
    for mutate in (
        lambda d: d["evidence"]["discovery"][1]["objects"][0].update(
            path=soft_path, ino=999
        ),
        lambda d: d["evidence"]["skipped"].append(dict(DISCOVERY_SKIP)),
        lambda d: d["evidence"].update(event_loss=1),
        lambda d: d["evidence"]["modules_skipped"].append(
            {"name": "whole refusal", "reason": "stale shape"}
        ),
        lambda d: d["functions"][0]["module"].update(ino=999),
        lambda d: d["evidence"].update(completeness="COMPLETE"),
        lambda d: d["evidence"].update(slots=68 + PROXY_PREFIX_SLOTS - 1),
        lambda d: d["evidence"].update(modules_skipped=[]),
        lambda d: [item.update(calls=0) for item in d["functions"]],
        # Audit F6: complete call loss on one provider is not two-provider
        # coverage, even with the other provider's call still present.
        lambda d: [item.update(calls=0) for item in d["functions"][68:]],
        lambda d: d["functions"][0].update(calls=0),
        # The prefix spill is exact in both directions.
        lambda d: d["evidence"].update(discovery_uncorroborated_candidates=PROXY_SPILL - 1),
        lambda d: d["evidence"].update(discovery_uncorroborated_candidates=PROXY_SPILL + 1),
        # A decoded table dropped from history, or relabeled as linked.
        lambda d: d["evidence"]["discovery"][1]["tables"].pop(),
        lambda d: d["evidence"]["discovery"][1]["tables"][0].update(linkage="manifest"),
        # The bounded module's decode is dropped rather than retained — the
        # cap bounds attachment, never discovery.
        lambda d: d["evidence"].update(
            table_entries=68,
            surfaces=[s for s in d["evidence"]["surfaces"] if s["functions"] == 68],
        ),
        # ... or kept as surfaces but not counted, or miscounted either way.
        lambda d: d["evidence"].update(table_entries=68),
        lambda d: d["evidence"].update(table_entries=68 + PROXY_DECODED_ENTRIES + 1),
        lambda d: d["evidence"]["surfaces"].pop(),
        # A surface neither module owns is a gap, never an allowance.
        lambda d: d["evidence"]["surfaces"][-1].update(source="/usr/lib/other.so table 3.2"),
        # A labeled slot in a heuristic proxy table is a mislabel, not
        # evidence; an unnamed or duplicated SoftHSM2 slot is a GT-2
        # regression, as is its table losing export linkage.
        lambda d: d["functions"][68].update(names=["C_Initialize"]),
        lambda d: d["functions"][0].update(names=["unknown"]),
        lambda d: d["functions"][1].update(names=list(d["functions"][0]["names"])),
        lambda d: d["evidence"]["discovery"][0]["tables"][0].update(linkage="heuristic"),
        lambda d: d["evidence"]["discovery"][0]["tables"][0].update(exports_agreeing=0),
        # A proxy slot reattributed to SoftHSM2 breaks the per-module split.
        lambda d: d["functions"][68].update(module=dict(soft_id)),
        # A target both providers publish is attached once: two probes per
        # slot, one reported function per slot.
        lambda d: d["evidence"].update(attached_probes=2 * (68 + PROXY_PREFIX_SLOTS) + 1),
        lambda d: d["functions"].pop(),
    ):
        bad = copy.deepcopy(proxy)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: validate_proxy_capacity_fallback(bad))
    # Audit F8: every other admitted 3.x family is accepted when it is
    # internally consistent — same table count, one shape, the maximal
    # reserve-capped prefix, and the slot/surface/call counts that shape
    # implies.
    for shape in ((3, 0), (3, 1)):
        entries = ADMITTED_PROXY_TABLE_SHAPES[shape]["entries"]
        prefix_tables = PROXY_PREFIX_TABLES_92
        spill = PROXY_TABLES - prefix_tables
        admitted = prefix_tables * (entries - 2) + 2
        older = copy.deepcopy(proxy)
        for index, table in enumerate(older["evidence"]["discovery"][1]["tables"]):
            table["version"] = list(shape)
            table["entries"] = (
                SHORT_PREFIX_SLOTS if index < prefix_tables else entries
            )
        label = f"table {shape[0]}.{shape[1]}"
        older["evidence"]["surfaces"] = [older["evidence"]["surfaces"][0]] + [
            {
                "walk": "full",
                "functions": entries,
                "acquisition": "ok",
                "source": f"{PROXY_MODULE_FIXTURE['path']} {label}",
            }
            for _ in range(spill)
        ] + [
            {
                "walk": "known_prefix",
                "functions": SHORT_PREFIX_SLOTS,
                "acquisition": "ok",
                "source": f"{PROXY_MODULE_FIXTURE['path']} {label}",
            }
            for _ in range(prefix_tables)
        ]
        older["evidence"].update(
            table_entries=68 + spill * entries + prefix_tables * 68,
            slots=68 + admitted,
            attached_probes=2 * (68 + admitted),
            discovery_uncorroborated_candidates=spill,
            semantic_unverified_slots=68 + admitted,
            modules_skipped=[
                {
                    "name": PROXY_MODULE_FIXTURE["path"],
                    "reason": proxy_prefix_reason(prefix_tables),
                }
            ],
        )
        older["functions"] = older["functions"][:68] + function_items(
            [(["unknown"], 1)] + [(["unknown"], 0)] * (admitted - 1),
            identity=proxy_id,
        )
        settle_fixture_verdict(older)
        validate_proxy_capacity_fallback(older)
        # ... but the pin stays exact per shape: a mixed build, a version
        # with the wrong entry count, an undeclared version, the wrong
        # admitted slots for the shape, and a malformed version all fail.
        mixed = copy.deepcopy(older)
        mixed["evidence"]["discovery"][1]["tables"][0]["version"] = [3, 2]
        mixed["evidence"]["discovery"][1]["tables"][0]["entries"] = PROXY_TABLE_ENTRIES
        rejected(lambda mixed=mixed: validate_proxy_capacity_fallback(mixed))
        for mutate in (
            lambda d: d["evidence"]["discovery"][1]["tables"][0].update(entries=PROXY_TABLE_ENTRIES),
            lambda d: [table.update(version=[3, 9]) for table in d["evidence"]["discovery"][1]["tables"]],
            lambda d: d["evidence"].update(slots=68 + PROXY_PREFIX_SLOTS),
            lambda d: d["evidence"]["discovery"][1]["tables"][0].update(version="3.0"),
        ):
            bad = copy.deepcopy(older)
            mutate(bad)
            settle_fixture_verdict(bad)
            rejected(lambda bad=bad: validate_proxy_capacity_fallback(bad))
    # Host-sized proxy prefix: the maximal N is taken against the
    # effective ceiling (effective minus its reserve), not the compiled
    # 1584. Six positives — the documented 662 downsized shape and the
    # 512 floor (4096-CPU/1-GiB object) across all three table shapes —
    # plus underfilled/N+1 maximality refusals and over-effective-count
    # refusals. Absent sizing keeps the compiled ceiling above.
    def build_sized_proxy(base, sizing, shape, prefix_tables):
        entries = ADMITTED_PROXY_TABLE_SHAPES[shape]["entries"]
        spill = PROXY_TABLES - prefix_tables
        admitted = prefix_tables * (entries - 2) + 2
        doc = copy.deepcopy(base)
        for index, table in enumerate(doc["evidence"]["discovery"][1]["tables"]):
            table["version"] = list(shape)
            table["entries"] = (
                SHORT_PREFIX_SLOTS if index < prefix_tables else entries
            )
        label = f"table {shape[0]}.{shape[1]}"
        doc["evidence"]["surfaces"] = [doc["evidence"]["surfaces"][0]] + [
            {
                "walk": "full",
                "functions": entries,
                "acquisition": "ok",
                "source": f"{PROXY_MODULE_FIXTURE['path']} {label}",
            }
            for _ in range(spill)
        ] + [
            {
                "walk": "known_prefix",
                "functions": SHORT_PREFIX_SLOTS,
                "acquisition": "ok",
                "source": f"{PROXY_MODULE_FIXTURE['path']} {label}",
            }
            for _ in range(prefix_tables)
        ]
        doc["evidence"].update(
            table_entries=68 + spill * entries + prefix_tables * 68,
            slots=68 + admitted,
            attached_probes=2 * (68 + admitted),
            discovery_uncorroborated_candidates=spill,
            semantic_unverified_slots=68 + admitted,
            modules_skipped=[
                {
                    "name": PROXY_MODULE_FIXTURE["path"],
                    "reason": proxy_prefix_reason(prefix_tables),
                }
            ],
            slot_sizing=copy.deepcopy(sizing),
        )
        doc["functions"] = doc["functions"][:68] + function_items(
            [(["unknown"], 1)] + [(["unknown"], 0)] * (admitted - 1),
            identity=proxy_id,
        )
        settle_fixture_verdict(doc)
        return doc, admitted
    sized_662 = {
        "requested_slots": 2112,
        "effective_slots": 662,
        "possible_cpus": 256,
        "mem_total_bytes": 2147483648,
        "budget_bytes": 67108864,
        "stats_bytes": 67072000,
    }
    sized_512 = {
        "requested_slots": 2112,
        "effective_slots": 512,
        "possible_cpus": 4096,
        "mem_total_bytes": 1073741824,
        "budget_bytes": 67108864,
        "stats_bytes": 889323520,
    }
    # The per-document formula reproduces the compiled pin when sizing
    # is absent, so the old 1584 ceiling behavior is preserved exactly.
    require(
        MAX_SLOTS - min(max(MAX_SLOTS * 25 // 100, 104), MAX_SLOTS)
        == PROXY_PREFIX_CEILING == 1584,
        "the compiled prefix ceiling pin drifted",
    )
    for sizing, want_tables in ((sized_662, 4), (sized_512, 3)):
        effective = sizing["effective_slots"]
        ceiling = effective - min(max(effective * 25 // 100, 104), effective)
        for shape in ((3, 2), (3, 0), (3, 1)):
            entries = ADMITTED_PROXY_TABLE_SHAPES[shape]["entries"]
            admitted = want_tables * (entries - 2) + 2
            # Literal maximality oracle: N is pinned, the ceiling is the
            # effective reserve-capped value (497 at 662, 384 at 512).
            require(
                68 + admitted <= ceiling
                < 68 + (want_tables + 1) * (entries - 2) + 2,
                f"sized oracle is not maximal: {effective}/{shape} N={want_tables}",
            )
            sized, _ = build_sized_proxy(proxy, sizing, shape, want_tables)
            validate_proxy_capacity_fallback(sized)
            # A consistent underfilled prefix and a consistent N+1 prefix
            # are both refused: strict maximality under the same ceiling.
            for off_tables in (want_tables - 1, want_tables + 1):
                bad, _ = build_sized_proxy(proxy, sizing, shape, off_tables)
                rejected(lambda bad=bad: validate_proxy_capacity_fallback(bad))
            # A record that contradicts the decoded tables is refused too.
            for off_record in (want_tables - 1, want_tables + 1):
                bad, _ = build_sized_proxy(proxy, sizing, shape, want_tables)
                bad["evidence"]["modules_skipped"] = [
                    {
                        "name": PROXY_MODULE_FIXTURE["path"],
                        "reason": proxy_prefix_reason(off_record),
                    }
                ]
                rejected(lambda bad=bad: validate_proxy_capacity_fallback(bad))
    for sizing in (sized_662, sized_512):
        oversized = copy.deepcopy(proxy)
        oversized["evidence"]["slot_sizing"] = copy.deepcopy(sizing)
        settle_fixture_verdict(oversized)
        rejected(lambda oversized=oversized: validate_proxy_capacity_fallback(oversized))
    print("proxy prefix follows the effective host-sized ceiling: OK")
    print("proxy capacity fallback accepts only its exact evidence shape: OK")

    # The derived manifest expectation is exactly the fixture's canary
    # build; any drift fails here, before the fixtures below consume it.
    matrix_fixture_transcription_matches_source()
    print("matrix fixture transcription matches the canary build: OK")
    run_transcription_drift_rows()
    print("matrix fixture drifts die in their named pins: OK")
    run_derivation_whitebox_rows()
    print("matrix derivation guards fire on hostile inputs: OK")
    # Wiring: the transcription check must end at the byte-exact backstop
    # (dropping that call would silently re-admit everything the
    # fine-grained pins cannot see).
    with open(__file__, encoding="utf-8") as handle:
        own_source = handle.read()
    transcription_body = own_source.split(
        "def matrix_fixture_transcription_matches_source():", 1
    )[1].split("\ndef ", 1)[0]
    require(
        "matrix_fixture_bytes_match_live()" in transcription_body,
        "transcription check lost its byte-exact call",
    )
    # Patch-table mechanism: exact-once application, chained rewrites, and
    # loud failure on missing or ambiguous old text.
    require(
        apply_fixture_patches(b"abc", ()) == b"abc",
        "empty patch table must be the identity",
    )
    require(
        apply_fixture_patches(
            b"abc", ((b"b", b"B", "test"), (b"B", b"BB", "test"))
        )
        == b"aBBc",
        "patches must chain in order",
    )
    for bad_patches in (
        ((b"z", b"q", "test"),),
        ((b"a", b"q", "test"),),
    ):
        try:
            apply_fixture_patches(b"aaXaa", bad_patches)
        except AssertionError:
            pass
        else:
            raise AssertionError("patch table accepted a bad application")
    print("matrix fixture patch table applies exactly once: OK")
    # The byte comparison normalises line endings and nothing else — not
    # even in the future: this static check reads the comparison code
    # itself and rejects any normaliser construct.
    with open(__file__, encoding="utf-8") as handle:
        fixture_bytes_comparison_has_no_normaliser(handle.read())
    # Each negative below carries exactly the two allowed line-ending
    # replaces, so it clears the count gate and dies only in its named
    # clause: removing any clause lets its negatives pass.
    crlf_replace = 'line.replace(b"\\r\\n", b"\\n")'
    for bad_snippet, message in (
        ("x = re.sub(a, b)", "forbidden normaliser"),
        ("x.strip(", "forbidden normaliser"),
        ("x.lower(", "forbidden normaliser"),
        ("x.upper(", "forbidden normaliser"),
        ("x.split(", "forbidden normaliser"),
        ("x.casefold(", "forbidden normaliser"),
        ("collapse_ws(x)", "forbidden normaliser"),
        ("normalize(x)", "forbidden normaliser"),
        ("unicodedata.normalize(x)", "forbidden normaliser"),
        ("x.encode(", "forbidden normaliser"),
        ("x.decode(", "forbidden normaliser"),
        ("import difflib", "forbidden normaliser"),
        ('x.replace("a", "b")', "replaces beyond line endings"),
    ):
        snippet = (
            "def f(): return " + bad_snippet + "\n"
            + crlf_replace + "\n" + crlf_replace
        )
        try:
            fixture_bytes_comparison_has_no_normaliser(snippet)
        except AssertionError as error:
            require(
                message in str(error),
                f"normaliser negative died elsewhere: {error}",
            )
        else:
            raise AssertionError(
                "normaliser self-check missed: " + bad_snippet
            )
    # The count gate: three line-ending replaces are one too many.
    try:
        fixture_bytes_comparison_has_no_normaliser(
            "def f(): return x\n"
            + crlf_replace + "\n" + crlf_replace + "\n" + crlf_replace
        )
    except AssertionError as error:
        require(
            "must normalise line endings on both sides" in str(error),
            f"replace-count negative died elsewhere: {error}",
        )
    else:
        raise AssertionError("normaliser self-check missed the replace count")
    # The helper-presence gate: a comparison missing a helper fails here,
    # not with an IndexError downstream.
    try:
        fixture_bytes_comparison_has_no_normaliser(
            "def matrix_fixture_bytes_match_live():\n    pass\n"
        )
    except AssertionError as error:
        require(
            "is missing" in str(error),
            f"missing-helper negative died elsewhere: {error}",
        )
    else:
        raise AssertionError("normaliser self-check missed the missing helper")
    print("matrix fixture comparison has no normaliser: OK")

    version = evidence_fixture(
        VERSION_SURFACES_SCANNED,
        sources=("scan", "manifest"),
        discovery_skipped=0,
    )
    version["discovery"][0]["tables"] = version_tables_fixture(VERSION_TABLES_SCANNED)
    version["surfaces"] = canary_surface_dicts(
        version["discovery"][0]["path"], MATRIX_SCAN_BASELINE_LP64
    )
    version.update(
        table_entries=1056,
        slots=104,
        attached_probes=208,
        vendor_interfaces=1,
        interface_list="ok",
        discovery_conflicts=1,
    )
    version["discovery"][0]["corroboration"] = ["conflict"]
    # Known-prefix scan (owner-approved 2026-09-27): the retired version
    # skip is never emitted, so the scanned matrix shape carries no
    # discovery skip at all — not even beside its manifest [3,9] table.
    safe = document_fixture(copy.deepcopy(version))
    safe["evidence"].update(SAFE_ALLOWANCES)
    settle_fixture_verdict(safe)
    validate_canary("default-safe-profile", safe)

    safe32 = copy.deepcopy(safe)
    safe32["evidence"]["surfaces"] = canary_surface_dicts(
        safe32["evidence"]["discovery"][0]["path"], MATRIX_SCAN_BASELINE_IA32
    )
    safe32["evidence"]["discovery"][0]["tables"] = version_tables_fixture(
        VERSION_TABLES_SCANNED_IA32)
    safe32["evidence"]["discovery"][0].update(
        corroborated=True,
        corroboration=["agreed"],
    )
    safe32["evidence"]["discovery_conflicts"] = 0
    require(
        surface_signature(safe32["evidence"]) == Counter({
            ("full", 68): 4, ("full", 92): 4, ("full", 104): 2,
            ("known_prefix", 68): 2, ("known_prefix", 92): 2,
            ("known_prefix", 104): 4, ("not_walked", 0): 1,
        }),
        "the IA32 matrix has exactly nineteen independently specified surfaces",
    )
    require(
        sum(table["source"] == "manifest"
            for table in safe32["evidence"]["discovery"][0]["tables"]) == 13,
        "the extra future-minor scan does not change the thirteen manifest rows",
    )
    settle_fixture_verdict(safe32)
    validate_canary("default-safe-profile", safe32, 32)
    rejected(lambda: validate_canary("default-safe-profile", safe32, 64))
    rejected(lambda: validate_canary("default-safe-profile", safe, 32))
    # Canary entry guards: width, lane/ABI match, acquisition, provider
    # count, typed rows, baseline rows, aliases, sources, corroboration,
    # capture shape and modules. A message pins the guard; None means the
    # removal accepts, so any refusal kills.
    try:
        validate_canary("default-safe-profile", safe, 16)
    except AssertionError as error:
        require(
            str(error).startswith("invalid canary target width"),
            f"bad target width died elsewhere: {error}",
        )
    else:
        raise AssertionError("bad canary target width was accepted")
    print("canary lanes refuse a bad target width: OK")
    try:
        validate_canary("object-ia32", safe, 64)
    except AssertionError as error:
        require(
            str(error).startswith("object lane contradicts"),
            f"object lane mismatch died elsewhere: {error}",
        )
    else:
        raise AssertionError("object lane mismatch was accepted")
    print("canary lanes refuse an object lane mismatch: OK")
    for name, mutate, message in (
        ("acquisition",
         lambda d: d["evidence"]["surfaces"][0].update(acquisition="failed"),
         "surface acquisition failure"),
        ("two-modules",
         lambda d: (
             d["evidence"]["discovery"].append(
                 copy.deepcopy(d["evidence"]["discovery"][0])),
             d["evidence"].update(discovery_conflicts=2),
         ),
         "version fixture needs one provider"),
        ("null-version",
         lambda d: d["evidence"]["discovery"][0]["tables"][0].update(version=None),
         # Dies at the typed boundary: the discovery overlay
         # restores the pre-fix5 table-row shape.
         "evidence-boundary: $.evidence.discovery[0].tables[0].version"),
        ("drop-baseline",
         lambda d: d["evidence"]["discovery"][0]["tables"].remove(
             next(table for table in d["evidence"]["discovery"][0]["tables"]
                  if table["source"] == "scan" and table["version"] == [3, 0])),
         "lost a required table"),
        ("baseline-linkage",
         lambda d: next(
             table for table in d["evidence"]["discovery"][0]["tables"]
             if table["source"] == "scan" and table["version"] == [2, 40]
         ).update(linkage="live_return"),
         "unallowed linkage"),
        ("baseline-agreeing",
         lambda d: next(
             table for table in d["evidence"]["discovery"][0]["tables"]
             if table["source"] == "scan" and table["version"] == [2, 40]
         ).update(exports_agreeing=2),
         "wrong export agreement"),
        ("aliases",
         lambda d: d["evidence"].update(aliased=[["C_X", "C_Y"]]),
         None),
        ("corroboration",
         lambda d: d["evidence"]["discovery"][0].update(
             corroboration=["conflict", "agreed"]),
         "unexpected corroboration"),
        ("mode",
         lambda d: d["capture"].update(mode="trace"),
         # Dies at the boundary: the product schema enums capture.mode.
         "evidence-boundary: $.capture.mode: value 'trace'"),
        ("modules",
         lambda d: d["capture"]["modules"][0].update(path="/other/p11.so"),
         None),
    ):
        bad = copy.deepcopy(safe)
        mutate(bad)
        settle_fixture_verdict(bad)
        try:
            validate_canary("default-safe-profile", bad)
        except AssertionError as error:
            if message is not None:
                require(
                    message in str(error),
                    f"{name} violation died elsewhere: {error}",
                )
        else:
            raise AssertionError(f"{name} violation was accepted")
    print("canary entry guards refuse their violations: OK")
    trace = copy.deepcopy(safe["evidence"])
    trace.update(privacy_mode="allowlisted", capture_aborted=None,
                 final_drain=False, counters_available=True,
                 trace_truncated=False)
    validate_canary("default-safe-trace", trace)
    print("canary accepts a healthy trace lane: OK")
    for name, mutate, message in (
        ("privacy",
         lambda d: d.update(privacy_mode="bogus-privacy"), "bogus-privacy"),
        ("aborted",
         # Dies at the boundary: the trace overlay rules capture_aborted null.
         lambda d: d.update(capture_aborted="bogus-abort"),
         "evidence-boundary: $.capture_aborted"),
        ("drain",
         lambda d: d.update(final_drain=True), "True"),
        ("counters",
         lambda d: d.update(counters_available=False), "False"),
    ):
        bad = copy.deepcopy(trace)
        mutate(bad)
        try:
            validate_canary("default-safe-trace", bad)
        except AssertionError as error:
            require(
                message in str(error),
                f"trace {name} died elsewhere: {error}",
            )
        else:
            raise AssertionError(f"trace {name} violation was accepted")
    print("canary trace guards refuse their violations: OK")
    # Independently literal H7 ledger expectations. These constructed documents
    # test the validator; they do not stand in for installed canary captures.
    object_ordinals = {
        "C_CreateObject": 20, "C_CopyObject": 21, "C_DestroyObject": 22,
        "C_GetObjectSize": 23, "C_GetAttributeValue": 24, "C_SetAttributeValue": 25,
        "C_FindObjects": 27, "C_EncryptInit": 29, "C_DecryptInit": 33,
        "C_DigestKey": 40, "C_SignInit": 42, "C_SignRecoverInit": 46,
        "C_VerifyInit": 48, "C_VerifyRecoverInit": 52, "C_GenerateKey": 58,
        "C_GenerateKeyPair": 59, "C_WrapKey": 60, "C_UnwrapKey": 61,
        "C_DeriveKey": 62, "C_SetOperationState": 17, "C_MessageEncryptInit": 72,
        "C_MessageDecryptInit": 77, "C_MessageSignInit": 82, "C_MessageVerifyInit": 87,
        "C_VerifySignatureInit": 94,
    }
    for bits, prior in ((64, safe), (32, safe32)):
        objects = copy.deepcopy(prior)
        objects["evidence"].update({name: 0 for name in COUNTERS})
        objects["evidence"].update(orphan_ops=1, operation_state_imports=1,
                                   discovery_conflicts=int(bits == 64))
        pairs = [([name], 6 if name == "C_GetAttributeValue" else 1)
                 for name in object_ordinals]
        pairs += [([f"C_Uncalled_{index}"], 0) for index in range(79)]
        objects["functions"] = function_items(pairs)
        for row in objects["functions"]:
            get = row["names"] == ["C_GetAttributeValue"]
            rvs = (0, 17, 18, 336, 5, 1) if get else (0,) if row["calls"] else ()
            row.update(forwarding_layer=False,
                       errors=5 if get else 0, pending_returns=0, in_flight=0,
                       latency_ns={"approximate": True, "p50": 1 if row["calls"] else None,
                                   "p95": 1 if row["calls"] else None,
                                   "p99": 1 if row["calls"] else None,
                                   "total": row["calls"], "max": int(row["calls"] > 0)},
                       rv_counts={f"0x{rv:016x}": 1 for rv in rvs},
                       rv_names={f"0x{rv:016x}": OBJECT_CANARY_RV_NAMES[rv] for rv in rvs})
            if row["names"][0] in object_ordinals:
                row["ordinals"] = [{"table_file_offset": None,
                                     "ordinal": object_ordinals[row["names"][0]]}]
        settle_fixture_verdict(objects)
        lane = "object-ia32" if bits == 32 else "object-lp64"
        validate_canary(lane, objects, bits)
        rejected(lambda: validate_canary(lane, prior, bits))
        rejected(lambda: validate_canary(lane, objects, 96 - bits))
        rejected(lambda: validate_canary("object-synthetic", objects, bits))
        for mutate in (
            lambda d: d["functions"].pop(),
            lambda d: d["functions"].clear(),
            lambda d: d["functions"][0].update(calls=0, rv_counts={}),
            lambda d: d["functions"][0].update(names=["C_Initialize"]),
            lambda d: d["functions"][0].update(calls=True),
            # Dies at the boundary now (closed rows); kept: it pins
            # boundary closedness through the lane entry.
            lambda d: d["functions"][0].update(pointer=0x1234),
            # Passes the boundary and every downstream row guard
            # (no reader touches it) and dies at the
            # object-canary row exact_keys: the lane's exact 15-key
            # row contract, beyond the boundary's allowance.
            lambda d: d["functions"][0].update(
                initialization={"outcome": "ok"}),
            lambda d: d["functions"][0].update(forwarding_layer=True),
            lambda d: d["functions"][0].pop("forwarding_layer"),
            lambda d: d["functions"][0]["ordinals"][0].update(ordinal=21),
            lambda d: d["functions"][1]["target"].update(file_offset=0x1000),
            lambda d: d["functions"][4]["rv_counts"].pop("0x0000000000000011"),
            lambda d: d["functions"][4]["rv_names"].pop("0x0000000000000011"),
            lambda d: d["functions"][4]["rv_names"].update({"0x0000000000000011": "CKR_OK"}),
            lambda d: d["functions"][4].update(errors=4),
            lambda d: d["functions"][4].update(pending_returns=1),
            lambda d: d["functions"][4]["rv_counts"].update({"0x11": 1}),
            lambda d: d["evidence"].update(event_loss=1),
            lambda d: d["evidence"].pop("interface_selection"),
        ):
            bad = copy.deepcopy(objects)
            mutate(bad)
            settle_fixture_verdict(bad)
            rejected(lambda bad=bad: validate_canary(lane, bad, bits))
        for name, mutate, message in (
            ("names-shape",
             lambda d: d["functions"][0].update(
                 names=["C_CreateObject", "C_X"], aliased=True),
             "one unaliased name"),
            ("duplicate-name",
             lambda d: d["functions"][1].update(names=["C_CreateObject"]),
             "duplicate/aliased object function"),
            ("forwarding",
             lambda d: d["functions"][0].update(forwarding_layer=True),
             "must not be a forwarding layer"),
            ("latency-keys",
             lambda d: d["functions"][0]["latency_ns"].pop("p50"),
             # Dies at the boundary: the product schema oneOfs latency_ns.
             "evidence-boundary: $.functions[0].latency_ns"),
            ("latency-validity",
             lambda d: d["functions"][0]["latency_ns"].update(max=999),
             "invalid object function latency"),
            ("latency-population",
             lambda d: d["functions"][0]["latency_ns"].update(p50=None),
             "exact call population"),
            ("ledger",
             lambda d: d["functions"][0].update(
                 names=["C_Unwanted"], calls=0, rv_counts={}, rv_names={},
                 latency_ns={"approximate": True, "p50": None, "p95": None,
                             "p99": None, "total": 1, "max": 1}),
             "complete 30-call ledger"),
        ):
            bad = copy.deepcopy(objects)
            mutate(bad)
            settle_fixture_verdict(bad)
            try:
                validate_canary(lane, bad, bits)
            except AssertionError as error:
                require(
                    message in str(error),
                    f"object {name} died elsewhere: {error}",
                )
            else:
                raise AssertionError(f"object {name} violation was accepted")
    print("object canary requires exact 30-call function/RV ledger and target ABI: OK")
    # Fix4 lane-owned kill: direct call bypassing the entry boundary.
    junked_latency = copy.deepcopy(objects)
    junked_latency["functions"][0]["latency_ns"]["junk"] = 1
    rejected(lambda: validate_object_canary_functions(junked_latency))
    print("object canary refuses a junk-key latency directly: OK")

    def last_scan_table(document):
        scan = [
            table
            for table in document["evidence"]["discovery"][0]["tables"]
            if table["source"] == "scan"
        ]
        require(scan, "fixture lost its scan tables")
        return scan[-1]

    def drop_last_scan_table(document):
        tables = document["evidence"]["discovery"][0]["tables"]
        tables.remove(last_scan_table(document))

    def duplicate_last_scan_table(document):
        tables = document["evidence"]["discovery"][0]["tables"]
        victim = last_scan_table(document)
        tables.insert(tables.index(victim) + 1, dict(victim))

    for label, mutate in (
        ("missing ia32 scan table", drop_last_scan_table),
        ("duplicate ia32 future-minor scan table", duplicate_last_scan_table),
        (
            "relabeled ia32 scan table",
            lambda d: last_scan_table(d).update(source="manifest"),
        ),
        (
            "wrong ia32 future-minor version",
            lambda d: last_scan_table(d).update(version=[3, 8]),
        ),
        (
            "wrong ia32 future-minor entry count",
            lambda d: last_scan_table(d).update(entries=92),
        ),
        ("missing ia32 future-minor surface", lambda d: d["evidence"]["surfaces"].pop()),
        (
            "duplicate ia32 future-minor surface",
            lambda d: d["evidence"]["surfaces"].append(dict(d["evidence"]["surfaces"][-1])),
        ),
        (
            "wrong ia32 future-minor walk",
            lambda d: d["evidence"]["surfaces"][-1].update(walk="full"),
        ),
        (
            "wrong ia32 future-minor surface count",
            lambda d: d["evidence"]["surfaces"][-1].update(functions=92),
        ),
    ):
        bad = copy.deepcopy(safe32)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: validate_canary("default-safe-profile", bad, 32))
    print("canary ABI-specific scan shapes and cross-width refusals: OK")
    # IA32 typed-layer kills: counter-neutral source mutations the backstop
    # cannot see (walk/functions unchanged), so only the exact typed
    # partition rejects — asserted by message, as on LP64. The
    # wrong-version case is a version-relabel regression (any suffix
    # matcher rejects it too); only wrong-object distinguishes the exact
    # full-source equality.
    for label, source in (
        ("wrong-object", "/evil/not-the-observed-provider.so table 3.9"),
        ("wrong-version", "/opt/p11.so table 3.8"),
    ):
        bad = copy.deepcopy(safe32)
        bad["evidence"]["surfaces"][-1]["source"] = source
        require(
            surface_signature(bad["evidence"])
            == surface_signature(safe32["evidence"]),
            f"ia32 typed-check mutation is not counter-neutral: {label}",
        )
        settle_fixture_verdict(bad)
        try:
            validate_canary("default-safe-profile", bad, 32)
        except AssertionError as error:
            require(
                str(error).startswith("canary scan table "),
                f"ia32 mutation rejected by another layer: {label}: {error}",
            )
        else:
            raise AssertionError(f"ia32 typed check missed: {label}")
    print("canary ia32 typed partition rejects counter-neutral mislabels: OK")

    for mutate in (
        lambda d: d["evidence"].pop("interface_selection"),
        lambda d: d["evidence"].update(attach_mechanisms=["secret-canary"]),
        lambda d: d.update(schema="p11scope/observed-profile/v2"),
    ):
        bad = copy.deepcopy(safe)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: validate_canary("default-safe-profile", bad))
    selection_doc = copy.deepcopy(safe)
    selection_doc["evidence"]["interface_selection"] = {
        "providers": [{"module": 0, "coverage": "observed"}],
        "standard_exports": [{"module": 0, "status": "present"}],
        "inventory_surfaces": [
            {"module": 0, "ordinal": 0, "kind": "legacy"},
            {"module": 0, "ordinal": 1, "kind": "interface"},
        ],
        "tuples": [{
            "module": 0,
            "request": {"name": "exact_standard", "version": "v3_0", "flags": 0},
            "rv": 0,
            "result": {"name": "exact_standard", "version": "v3_0", "flags": "zero"},
            "table_match": True,
            "inventory_matches": [
                {"surface": 0, "name_agrees": False, "version_agrees": True},
                {"surface": 1, "name_agrees": True, "version_agrees": True},
            ],
            "authority": "inventory",
            "count": U64_MAX,
        }],
        "selection_truncated": False,
    }
    exact_profile_v3_selection(selection_doc)
    sized_selection = copy.deepcopy(selection_doc)
    sized_selection["evidence"]["slot_sizing"] = copy.deepcopy(
        sized["evidence"]["slot_sizing"]
    )
    exact_profile_v3_selection(sized_selection)
    for validator, live_document in (
        (exact_metrics_schema, clean),
        (exact_profile_v3_selection, selection_doc),
    ):
        for invalid in (True, "1", -1, U64_MAX + 1):
            bad = copy.deepcopy(live_document)
            bad["evidence"]["task_uprobe_link_losses"] = invalid
            rejected(lambda bad=bad, validator=validator: validator(bad))
        bad = copy.deepcopy(live_document)
        bad["evidence"].update(task_uprobe_link_losses=1, completeness="COMPLETE")
        rejected(lambda bad=bad, validator=validator: validator(bad))
    print("live profile-v3 and metrics-v3 task-uprobe loss typing and verdict gate are exact: OK")
    for validator, live_document in (
        (exact_metrics_schema, clean),
        (exact_capture_modules, clean),
        (exact_profile_v3_selection, selection_doc),
        (exact_capture_modules, selection_doc),
    ):
        for scope in ("pid", "cgroup", "system"):
            candidate = copy.deepcopy(live_document)
            candidate["capture"]["scope"] = scope
            if "attach_backend" in candidate["evidence"]:
                candidate["evidence"]["attach_backend"]["scope_filter"] = (
                    "perf-task+bpf" if scope == "pid" else None
                )
            validator(candidate)
        for invalid in (
            None, False, 4242, ["pid"], {"scope": "pid"}, "",
            "unknown", "pid:424242991", "/sys/fs/cgroup/private.scope",
        ):
            bad = copy.deepcopy(live_document)
            bad["capture"]["scope"] = invalid
            rejected(lambda bad=bad, validator=validator: validator(bad))
        missing = copy.deepcopy(live_document)
        del missing["capture"]["scope"]
        rejected(lambda validator=validator: validator(missing))
    print("capture.scope is exactly pid, cgroup, or system on current profile and metrics: OK")
    run_profile = copy.deepcopy(selection_doc)
    run_profile["evidence"]["child_still_running"] = False
    run_profile["evidence"]["run_tree_handed_back"] = 0
    exact_profile_v3_selection(run_profile, run=True)
    run_trace = copy.deepcopy(run_profile["evidence"])
    run_trace.update(
        privacy_mode="allowlisted", capture_aborted=None, final_drain=False,
        counters_available=True, trace_truncated=False,
    )
    exact_profile_v3_selection(run_trace, terminal=True, run=True)
    sized_run = copy.deepcopy(run_profile)
    sized_run["evidence"]["slot_sizing"] = copy.deepcopy(
        sized["evidence"]["slot_sizing"]
    )
    exact_profile_v3_selection(sized_run, run=True)
    sized_trace = copy.deepcopy(run_trace)
    sized_trace["slot_sizing"] = copy.deepcopy(sized["evidence"]["slot_sizing"])
    exact_profile_v3_selection(sized_trace, terminal=True, run=True)
    print("slot_sizing rides the profile, run, and terminal lanes unchanged: OK")
    # Terminal trace EVIDENCE carries the operator-miss lists like the
    # profile lane (`trace --module <miss>` publishes them): one twin
    # per key, each with its shape negative.
    missed_trace = copy.deepcopy(run_trace)
    missed_trace["unmatched_modules"] = ["/nonexistent/pkcs11.so"]
    exact_profile_v3_selection(missed_trace, terminal=True, run=True)
    bad_missed = copy.deepcopy(missed_trace)
    bad_missed["unmatched_modules"] = ["/nonexistent/pkcs11.so", 42]
    rejected(lambda: exact_profile_v3_selection(bad_missed, terminal=True, run=True))
    print("unmatched_modules rides the terminal trace lane with its shape: OK")
    fwd_trace = copy.deepcopy(run_trace)
    fwd_trace["unmatched_forwarding"] = ["nope.so"]
    exact_profile_v3_selection(fwd_trace, terminal=True, run=True)
    bad_fwd = copy.deepcopy(fwd_trace)
    bad_fwd["unmatched_forwarding"] = "nope.so"
    rejected(lambda: exact_profile_v3_selection(bad_fwd, terminal=True, run=True))
    print("unmatched_forwarding rides the terminal trace lane with its shape: OK")
    excluded_trace = copy.deepcopy(run_trace)
    excluded_trace["excluded_modules"] = [
        {"path": "/lib/x.so", "dev": 8, "ino": 42, "processes": 3}
    ]
    exact_profile_v3_selection(excluded_trace, terminal=True, run=True)
    bad_excluded = copy.deepcopy(excluded_trace)
    bad_excluded["excluded_modules"] = [
        {"path": "/lib/x.so", "dev": 8, "ino": 42, "processes": 0}
    ]
    rejected(lambda: exact_profile_v3_selection(bad_excluded, terminal=True, run=True))
    print("excluded_modules rides the terminal trace lane with its shape: OK")
    external_pid = copy.deepcopy(run_profile)
    rejected(lambda: exact_profile_v3_selection(external_pid, run=False))
    unreadable_match = copy.deepcopy(selection_doc)
    unreadable_tuple = unreadable_match["evidence"]["interface_selection"]["tuples"][0]
    unreadable_tuple["result"]["name"] = "unreadable"
    unreadable_tuple["inventory_matches"][1]["name_agrees"] = False
    unreadable_tuple["authority"] = "none"
    exact_profile_v3_selection(unreadable_match)
    null_name_match = copy.deepcopy(unreadable_match)
    null_name_match["evidence"]["interface_selection"]["tuples"][0]["result"]["name"] = "null"
    exact_profile_v3_selection(null_name_match)
    unreadable_version = copy.deepcopy(selection_doc)
    unreadable_tuple = unreadable_version["evidence"]["interface_selection"]["tuples"][0]
    unreadable_tuple["result"]["version"] = "unreadable"
    for match in unreadable_tuple["inventory_matches"]:
        match["version_agrees"] = False
    unreadable_tuple["authority"] = "none"
    exact_profile_v3_selection(unreadable_version)
    for coverage in sorted(SELECTION_COVERAGE):
        candidate = copy.deepcopy(selection_doc)
        candidate["evidence"]["interface_selection"]["providers"][0]["coverage"] = coverage
        candidate["evidence"]["completeness"] = "PARTIAL"
        settle_fixture_verdict(candidate)
        exact_profile_v3_selection(candidate)
    for status in sorted(STANDARD_EXPORT_STATUS):
        candidate = copy.deepcopy(selection_doc)
        candidate["evidence"]["interface_selection"]["standard_exports"][0]["status"] = status
        candidate["evidence"]["completeness"] = "PARTIAL"
        settle_fixture_verdict(candidate)
        exact_profile_v3_selection(candidate)
    for name in sorted(SELECTION_NAME_CLASSES):
        candidate = copy.deepcopy(selection_doc)
        tuple_ = candidate["evidence"]["interface_selection"]["tuples"][0]
        tuple_.update(rv=1, result=None, table_match=False, inventory_matches=[], authority="none")
        tuple_["request"]["name"] = name
        exact_profile_v3_selection(candidate)
    for version_class in sorted(SELECTION_VERSION_CLASSES):
        candidate = copy.deepcopy(selection_doc)
        tuple_ = candidate["evidence"]["interface_selection"]["tuples"][0]
        tuple_.update(rv=1, result=None, table_match=False, inventory_matches=[], authority="none")
        tuple_["request"]["version"] = version_class
        exact_profile_v3_selection(candidate)
    for field, classes in (("name", SELECTION_NAME_CLASSES),
                           ("version", SELECTION_VERSION_CLASSES)):
        for class_ in sorted(classes):
            candidate = copy.deepcopy(selection_doc)
            tuple_ = candidate["evidence"]["interface_selection"]["tuples"][0]
            tuple_.update(table_match=False, inventory_matches=[], authority="none")
            tuple_["result"][field] = class_
            candidate["evidence"]["completeness"] = "PARTIAL"
            settle_fixture_verdict(candidate)
            exact_profile_v3_selection(candidate)
    for mutate in (
        lambda d: d["evidence"]["interface_selection"].update(secret="canary"),
        lambda d: d["evidence"]["interface_selection"]["providers"].append(
            {"module": 0, "coverage": "observed"}
        ),
        lambda d: d["evidence"]["interface_selection"]["providers"][0].update(module=1),
        lambda d: d["evidence"]["interface_selection"]["providers"][0].update(coverage="secret-canary"),
        lambda d: d["evidence"]["interface_selection"]["standard_exports"][0].update(status="unknown"),
        lambda d: d["evidence"]["interface_selection"]["inventory_surfaces"].reverse(),
        lambda d: d["evidence"]["interface_selection"]["inventory_surfaces"][1].update(ordinal=0),
        lambda d: d["evidence"]["interface_selection"]["tuples"].__imul__(17),
        lambda d: d["evidence"]["interface_selection"]["tuples"].append(
            copy.deepcopy(d["evidence"]["interface_selection"]["tuples"][0])
        ),
        lambda d: d["evidence"]["interface_selection"]["tuples"][0].update(count=0),
        lambda d: d["evidence"]["interface_selection"]["tuples"][0]["request"].update(name="secret-canary"),
        lambda d: d["evidence"]["interface_selection"]["tuples"][0].update(result=None),
        lambda d: d["evidence"]["interface_selection"]["tuples"][0].update(authority="none"),
        lambda d: d["evidence"]["interface_selection"]["tuples"][0]["inventory_matches"].reverse(),
        lambda d: d["evidence"]["interface_selection"]["tuples"][0]["inventory_matches"][0].update(surface=2),
        lambda d: d["evidence"]["interface_selection"]["tuples"][0]["inventory_matches"][0].update(name_agrees=True),
        lambda d: d["evidence"].update(pid_descendant_gaps=-1),
        lambda d: d["evidence"].update(multi_rebuild_gaps=U64_MAX + 1),
        lambda d: d["evidence"].update(pid_descendant_gaps_admitted=-1),
        lambda d: d["evidence"].update(member_stop_attached=-1),
        lambda d: d["evidence"].update(member_stop_unattached=U64_MAX + 1),
        lambda d: d["evidence"].update(
            pid_descendant_gaps=2, pid_descendant_gaps_admitted=3
        ),
    ):
        bad = copy.deepcopy(selection_doc)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_profile_v3_selection(bad))
    exit_rescan_self_test(selection_doc)
    unordered = copy.deepcopy(selection_doc)
    failed = copy.deepcopy(unordered["evidence"]["interface_selection"]["tuples"][0])
    failed.update(rv=5, result=None, table_match=False, inventory_matches=[], authority="none", count=1)
    unordered["evidence"]["interface_selection"]["tuples"].append(failed)
    unordered["evidence"]["interface_selection"]["tuples"].sort(
        key=selection_tuple_key, reverse=True
    )
    rejected(lambda: exact_profile_v3_selection(unordered))
    bad_unreadable = copy.deepcopy(unreadable_match)
    bad_unreadable["evidence"]["interface_selection"]["tuples"][0]["inventory_matches"][1]["name_agrees"] = True
    rejected(lambda: exact_profile_v3_selection(bad_unreadable))
    unreadable_authority = copy.deepcopy(unreadable_match)
    unreadable_authority["evidence"]["interface_selection"]["tuples"][0]["authority"] = "inventory"
    rejected(lambda: exact_profile_v3_selection(unreadable_authority))
    authority_none = copy.deepcopy(selection_doc)
    authority_none_tuple = authority_none["evidence"]["interface_selection"]["tuples"][0]
    authority_none_tuple.update(table_match=False, inventory_matches=[], authority="none")
    authority_none["evidence"]["completeness"] = "COMPLETE"
    rejected(lambda: exact_profile_v3_selection(authority_none))
    unreadable_match["evidence"]["completeness"] = "COMPLETE"
    rejected(lambda: exact_profile_v3_selection(unreadable_match))
    semantic_duplicate = copy.deepcopy(selection_doc)
    original = semantic_duplicate["evidence"]["interface_selection"]["tuples"][0]
    reordered = {key: original[key] for key in reversed(original)}
    semantic_duplicate["evidence"]["interface_selection"]["tuples"] = [original, reordered]
    semantic_duplicate["evidence"]["interface_selection"]["tuples"].sort(
        key=selection_tuple_key
    )
    rejected(lambda: exact_profile_v3_selection(semantic_duplicate))
    extra_profile = copy.deepcopy(selection_doc)
    extra_profile["evidence"]["secret_selection_payload"] = "CANARY"
    rejected(lambda: exact_profile_v3_selection(extra_profile))
    sixteen = copy.deepcopy(selection_doc)
    sixteen["evidence"]["interface_selection"]["tuples"] = []
    for rv in range(1, 17):
        tuple_ = copy.deepcopy(selection_doc["evidence"]["interface_selection"]["tuples"][0])
        tuple_.update(rv=rv, result=None, table_match=False, inventory_matches=[], authority="none", count=U64_MAX)
        sixteen["evidence"]["interface_selection"]["tuples"].append(tuple_)
    sixteen["evidence"]["interface_selection"]["tuples"].sort(key=selection_tuple_key)
    exact_profile_v3_selection(sixteen)
    surface_bound = copy.deepcopy(selection_doc)
    surface_bound["evidence"]["interface_selection"].update(
        inventory_surfaces=[
            {"module": 0, "ordinal": ordinal, "kind": "interface"}
            for ordinal in range(512)
        ],
        tuples=[],
    )
    exact_profile_v3_selection(surface_bound)
    surface_overflow = copy.deepcopy(surface_bound)
    surface_overflow["evidence"]["interface_selection"]["inventory_surfaces"].append(
        {"module": 0, "ordinal": 512, "kind": "interface"}
    )
    rejected(lambda: exact_profile_v3_selection(surface_overflow))
    module_bound = copy.deepcopy(selection_doc)
    module_bound["evidence"]["discovery"] = [
        copy.deepcopy(selection_doc["evidence"]["discovery"][0]) for _ in range(512)
    ]
    module_bound["evidence"]["interface_selection"].update(
        providers=[{"module": module, "coverage": "observed"} for module in range(512)],
        standard_exports=[{"module": module, "status": "present"} for module in range(512)],
        inventory_surfaces=[], tuples=[],
    )
    exact_profile_v3_selection(module_bound)
    for field, record in (
        ("providers", {"module": 512, "coverage": "observed"}),
        ("standard_exports", {"module": 512, "status": "present"}),
    ):
        overflow = copy.deepcopy(module_bound)
        overflow["evidence"]["discovery"].append(
            copy.deepcopy(selection_doc["evidence"]["discovery"][0])
        )
        overflow["evidence"]["interface_selection"][field].append(record)
        rejected(lambda overflow=overflow: exact_profile_v3_selection(overflow))
    for mechanisms in ([], ["per-offset"], ["uprobe-multi"], ["per-offset", "uprobe-multi"]):
        candidate = copy.deepcopy(selection_doc)
        candidate["evidence"]["attached_probes"] = 0 if not mechanisms else 2
        candidate["evidence"]["attach_mechanisms"] = mechanisms
        exact_profile_v3_selection(candidate)
    for mechanisms in (["per-offset", "per-offset"], ["uprobe-multi", "per-offset"]):
        candidate = copy.deepcopy(selection_doc)
        candidate["evidence"]["attach_mechanisms"] = mechanisms
        rejected(lambda candidate=candidate: exact_profile_v3_selection(candidate))
    # DR-CLASSIC-PID0: the attach-backend disclosure is closed and consistent.
    for backend, mechanisms in (
        ({"selection": "auto", "fallback": None, "scope_filter": "kernel-pid+bpf"},
         ["uprobe-multi"]),
        ({"selection": "auto", "fallback": "uprobe-multi under --pid needs a proven kernel "
          "pid filter: the kernel uprobe-multi pid filter fired for 1 of 2 threads",
          "scope_filter": "perf-task+bpf"}, ["per-offset"]),
        ({"selection": "singles", "fallback": None, "scope_filter": "perf-task+bpf"},
         ["per-offset"]),
        ({"selection": "multi", "fallback": None, "scope_filter": "kernel-pid+bpf"},
         ["per-offset", "uprobe-multi"]),
    ):
        candidate = copy.deepcopy(selection_doc)
        candidate["evidence"]["attach_backend"] = backend
        candidate["evidence"]["attach_mechanisms"] = mechanisms
        exact_profile_v3_selection(candidate)
    for backend, mechanisms in (
        ({"selection": "auto", "fallback": None}, ["per-offset"]),
        ({"selection": "auto", "fallback": None, "scope_filter": None, "pid": 1},
         ["per-offset"]),
        ({"selection": "always", "fallback": None, "scope_filter": "perf-task+bpf"},
         ["per-offset"]),
        ({"selection": "auto", "fallback": "", "scope_filter": "perf-task+bpf"},
         ["per-offset"]),
        ({"selection": "auto", "fallback": "attach /usr/lib/provider.so refused",
          "scope_filter": "perf-task+bpf"}, ["per-offset"]),
        ({"selection": "singles", "fallback": "probe failed", "scope_filter": "perf-task+bpf"},
         ["per-offset"]),
        ({"selection": "auto", "fallback": "probe failed", "scope_filter": "perf-task+bpf"},
         ["uprobe-multi"]),
        ({"selection": "auto", "fallback": "probe failed", "scope_filter": "kernel-pid+bpf"},
         ["per-offset"]),
        ({"selection": "auto", "fallback": None, "scope_filter": "kernel-pid"},
         ["per-offset"]),
        ({"selection": "auto", "fallback": None, "scope_filter": None}, ["per-offset"]),
    ):
        candidate = copy.deepcopy(selection_doc)
        candidate["evidence"]["attach_backend"] = backend
        candidate["evidence"]["attach_mechanisms"] = mechanisms
        rejected(lambda candidate=candidate: exact_profile_v3_selection(candidate))
    print("profile-v3 attach backend disclosure is closed and consistent: OK")
    two_modules = copy.deepcopy(selection_doc)
    two_modules["evidence"]["discovery"].append(copy.deepcopy(two_modules["evidence"]["discovery"][0]))
    two_modules["evidence"]["interface_selection"]["inventory_surfaces"][1]["module"] = 1
    rejected(lambda: exact_profile_v3_selection(two_modules))
    count_only = copy.deepcopy(selection_doc)
    tuple_ = count_only["evidence"]["interface_selection"]["tuples"][0]
    tuple_.update(table_match=False, inventory_matches=[], authority="selection_count_only")
    count_only["evidence"]["completeness"] = "PARTIAL"
    settle_fixture_verdict(count_only)
    exact_profile_v3_selection(count_only)
    # Retained targets are proven separately from finite returned metadata.
    # Count-only tuples never grant API naming, inventory or semantic authority.
    for metadata_request_name in sorted(SELECTION_NAME_CLASSES):
        for metadata_result_name in sorted(SELECTION_NAME_CLASSES):
            for metadata_version in sorted(SELECTION_VERSION_CLASSES - {"null"}):
                for metadata_flags in ("zero", "fork_safe", "other"):
                    metadata_candidate = copy.deepcopy(count_only)
                    metadata_tuple = metadata_candidate["evidence"]["interface_selection"]["tuples"][0]
                    metadata_tuple["request"].update(name=metadata_request_name)
                    metadata_tuple["result"].update(name=metadata_result_name, version=metadata_version, flags=metadata_flags)
                    settle_fixture_verdict(metadata_candidate)
                    exact_profile_v3_selection(metadata_candidate)
    for mutate in (
        lambda t: t["result"].update(flags=0),
        lambda t: t["result"].update(version="null"),
        lambda t: t.update(rv=1),
        lambda t: t.update(result=None),
    ):
        invalid = copy.deepcopy(count_only)
        mutate(invalid["evidence"]["interface_selection"]["tuples"][0])
        rejected(lambda invalid=invalid: exact_profile_v3_selection(invalid))
    no_authority = copy.deepcopy(selection_doc)
    no_authority_tuple = no_authority["evidence"]["interface_selection"]["tuples"][0]
    no_authority_tuple.update(table_match=False, inventory_matches=[], authority="none")
    no_authority["evidence"]["completeness"] = "PARTIAL"
    for authority, candidate in {
        "inventory": selection_doc,
        "selection_count_only": count_only,
        "none": no_authority,
    }.items():
        require(candidate["evidence"]["interface_selection"]["tuples"][0]["authority"] == authority,
                f"authority fixture mismatch: {authority}")
        settle_fixture_verdict(candidate)
        exact_profile_v3_selection(candidate)
    overflow_count = copy.deepcopy(selection_doc)
    overflow_count["evidence"]["interface_selection"]["tuples"][0]["count"] = U64_MAX + 1
    rejected(lambda: exact_profile_v3_selection(overflow_count))
    full_width = copy.deepcopy(no_authority)
    full_width_tuple = full_width["evidence"]["interface_selection"]["tuples"][0]
    full_width_tuple["request"]["flags"] = U64_MAX
    full_width_tuple["result"]["flags"] = "other"
    exact_profile_v3_selection(full_width)
    # A raw result flags word (here a hostile "SECRET!!" sentinel) is never
    # accepted: only the finite class may be published.
    for raw in (0, 1, 0x5345_4352_4554_2121, U64_MAX):
        leaked = copy.deepcopy(full_width)
        leaked["evidence"]["interface_selection"]["tuples"][0]["result"]["flags"] = raw
        rejected(lambda leaked=leaked: exact_profile_v3_selection(leaked))
    full_width_rv = copy.deepcopy(selection_doc)
    full_width_rv_tuple = full_width_rv["evidence"]["interface_selection"]["tuples"][0]
    full_width_rv_tuple.update(
        rv=U64_MAX, result=None, table_match=False, inventory_matches=[], authority="none",
    )
    exact_profile_v3_selection(full_width_rv)
    for field, value in (
        ("request.flags", U64_MAX + 1), ("request.flags", True),
        ("result.flags", U64_MAX + 1), ("result.flags", True), ("result.flags", "fork-safe"),
        ("rv", U64_MAX + 1), ("rv", True),
    ):
        invalid = copy.deepcopy(selection_doc)
        tuple_ = invalid["evidence"]["interface_selection"]["tuples"][0]
        if field == "request.flags":
            tuple_["request"]["flags"] = value
        elif field == "result.flags":
            tuple_["result"]["flags"] = value
        else:
            tuple_["rv"] = value
        rejected(lambda invalid=invalid: exact_profile_v3_selection(invalid))
    allowlist = Path("docs/privacy/allowlist-v2.md").read_text(encoding="utf-8")
    expected_matrix = [
        f"| {selector * 2 + flags} | selector {selector} | {flags} | "
        f"`{'null' if selector == 0 else 'exact_standard'}` | "
        f"`{('null', 'null', 'v3_0', 'v3_1', 'v3_2')[selector]}` |"
        for selector in range(5) for flags in range(2)
    ]
    require(selection_matrix_rows(allowlist) == expected_matrix,
            "allowlist-v2 selector matrix is not exact")
    for extra_row in (
        "| 10 | selector 4 | 1 | `exact_standard` | `v3_2` |",
        "| malformed | selector 0 | 0 | `null` | `null` |",
    ):
        widened = allowlist.replace(expected_matrix[-1], expected_matrix[-1] + "\n" + extra_row)
        rejected(lambda widened=widened: require(
            selection_matrix_rows(widened) == expected_matrix,
            "widened allowlist-v2 selector matrix",
        ))
    normalized_allowlist = " ".join(allowlist.split())
    for statement in (
        "`selection_evidence` has exactly `acquisition`, `queries`, `tables`, and `selection_truncated`.",
        "For `export_absent` and `export_outside_module`, `queries` and `tables` are empty and `selection_truncated` is false.",
        "For `queried`, `queries` contains exactly the ten rows above and `selection_truncated` is boolean.",
        "Each row has exactly `selector`, `request`, `rv`, `result`, `inventory_matches`, `selection_table`, `authority`, and `helper_failure`.",
        "`null_output` and `unreadable_interface` require `result=null`.",
        "A successful query with `result=null` permits only `null_output`, `unreadable_interface`, or `provider_changed`.",
        "Only `unreadable_name`, `unreadable_version`, `unreadable_table`, `outside_provider`, `unresolved_function`, and `provider_changed` may coexist with a factual non-null result.",
        "With a factual non-null result, `unreadable_name` requires a `null` or `unreadable` result name; `unreadable_version` requires an `unreadable` result version; and `unreadable_table` requires a `null`, `v2_40`, `v3_0`, `v3_1`, `v3_2`, or `other` result version.",
        "`inventory_matches` is a sorted, unique array of at most 16 exact `{surface, name_agrees, version_agrees}` records.",
        "Authority is exactly `inventory`, `selection_count_only`, or `none`.",
        "That failure class is exactly `null_output`, `unreadable_interface`, `unreadable_name`, `unreadable_version`, `unreadable_table`, `outside_provider`, `unresolved_function`, or `provider_changed`.",
        "Each table id is an integer from 0 through 9, its version is metadata, its walk is `full`, `known_prefix`, or `unreadable`, and it contains at most 104 canonical function records with `semantic_authorized=false`.",
        "A selector is an integer from 0 through 4 and request flags are exactly 0 or 1.",
    ):
        require(statement in normalized_allowlist,
                f"allowlist-v2 omits exact relation: {statement}")
    loss = copy.deepcopy(selection_doc)
    loss["evidence"]["interface_selection"]["providers"][0]["coverage"] = "observed_uncovered"
    loss["evidence"]["completeness"] = "COMPLETE"
    rejected(lambda: exact_profile_v3_selection(loss))
    print("profile-v3 selection fields, bounds, order, enums, cross-references, and loss verdict are exact: OK")
    bounded_skips = copy.deepcopy(safe["evidence"])
    bounded_skips["skipped"] = [dict(DISCOVERY_SKIP)]
    discovery_skips(bounded_skips)
    for leaked_subject in (
        "/home/operator/private/bystander",
        "pid 4242",
        "/sys/fs/cgroup/user.slice/private.scope",
    ):
        bad = copy.deepcopy(bounded_skips)
        bad["skipped"][0]["name"] = leaked_subject
        rejected(lambda bad=bad: discovery_skips(bad))
    for leaked_reason in (
        "/home/operator/private/bystander",
        "scanning pid 4242: /proc/4242/maps",
        "/sys/fs/cgroup/user.slice/private.scope",
        "arbitrary error-chain text",
    ):
        bad = copy.deepcopy(bounded_skips)
        bad["skipped"][0]["reason"] = leaked_reason
        rejected(lambda bad=bad: discovery_skips(bad))
    gated_null = copy.deepcopy(bounded_skips)
    gated_null["skipped"] = [dict(UNKNOWN_NULL_SKIP)]
    discovery_skips(gated_null)
    require(
        entry_skips(gated_null) == [dict(UNKNOWN_NULL_SKIP)],
        f"gated null is not an entry oracle item: {entry_skips(gated_null)}",
    )
    require(
        discovery_skips(gated_null) == [],
        f"gated null leaks into discovery skips: {discovery_skips(gated_null)}",
    )
    for wrong_reason in (DISCOVERY_UNAVAILABLE, TABLE_UNAVAILABLE, ENTRY_UNAVAILABLE):
        bad = copy.deepcopy(bounded_skips)
        bad["skipped"] = [{"name": "unknown", "reason": wrong_reason}]
        rejected(lambda bad=bad: discovery_skips(bad))
    handoff = copy.deepcopy(bounded_skips)
    handoff["skipped"] = [
        {"name": name, "reason": reason}
        for name, reasons in HANDOFF_REASONS_BY_SUBJECT.items()
        for reason in sorted(reasons)
    ]
    discovery_skips(handoff)
    require(
        entry_skips(handoff) == [],
        f"handoff gaps leak into entry skips: {entry_skips(handoff)}",
    )
    require(
        discovery_skips(handoff) == [],
        f"handoff gaps leak into discovery skips: {discovery_skips(handoff)}",
    )
    for name, reasons in HANDOFF_REASONS_BY_SUBJECT.items():
        for reason in DISCOVERY_REASONS | ENTRY_REASONS | RUN_TREE_REASONS:
            if reason in reasons:
                continue
            bad = copy.deepcopy(bounded_skips)
            bad["skipped"] = [{"name": name, "reason": reason}]
            rejected(lambda bad=bad: discovery_skips(bad))
    for reason in HANDOFF_REASONS:
        bad = copy.deepcopy(bounded_skips)
        bad["skipped"] = [{"name": DISCOVERY_SUBJECT, "reason": reason}]
        rejected(lambda bad=bad: discovery_skips(bad))
    # The deadline reason belongs to the original root tail only.
    for name in HANDOFF_SUBJECTS - {HANDOFF_GAP_ORIGINAL_ROOT_TAIL}:
        bad = copy.deepcopy(bounded_skips)
        bad["skipped"] = [{"name": name, "reason": HANDOFF_TAIL_DEADLINE}]
        rejected(lambda bad=bad: discovery_skips(bad))
    print("capture skip names and reasons are bounded before JSON output: OK")
    bad = copy.deepcopy(safe)
    bad["evidence"]["attached_probes"] = 206
    rejected(lambda: validate_canary("default-safe-profile", bad))
    # The same exact target seen in both sources is one table entry. Source
    # provenance still retains all sixteen table records, so changing this to
    # their summed entry total must be rejected.
    bad = copy.deepcopy(safe)
    bad["evidence"]["table_entries"] = 1216
    rejected(lambda: validate_canary("default-safe-profile", bad))
    print("canary baseline matrix 1056/104/208 with 16 mixed surfaces: OK")
    # The scan's own contribution is not optional: dropping the three exact
    # source-labelled tables it decoded, or the conflict they imply, must fail.
    bad = copy.deepcopy(safe)
    bad["evidence"]["discovery_conflicts"] = 0
    rejected(lambda: validate_canary("default-safe-profile", bad))
    bad = copy.deepcopy(safe)
    bad["evidence"]["discovery"][0]["tables"] = [
        table
        for table in bad["evidence"]["discovery"][0]["tables"]
        if table["source"] != "scan"
    ]
    rejected(lambda: validate_canary("default-safe-profile", bad))
    bad = copy.deepcopy(safe)
    bad["evidence"]["discovery"][0]["sources"] = ["manifest"]
    rejected(lambda: validate_canary("default-safe-profile", bad))
    print("canary scan contribution is required: OK")

    # The freeze lane: same provider, same policy, manifest alone.
    freeze_evidence = evidence_fixture(VERSION_SURFACES, sources=("manifest",))
    freeze_evidence["discovery"][0]["tables"] = version_tables_fixture(
        VERSION_TABLES_MANIFEST_ONLY)
    freeze_evidence["surfaces"] = canary_surface_dicts(
        freeze_evidence["discovery"][0]["path"], []
    )
    freeze_evidence.update(
        table_entries=1056,
        slots=104,
        attached_probes=208,
        vendor_interfaces=1,
        interface_list="ok",
        discovery_uncorroborated=1,
        **UNSAFE_ALLOWANCES,
    )
    freeze = document_fixture(freeze_evidence, privacy="unsafe-unvalidated-metadata")
    validate_canary("freeze-unsafe-profile", freeze)
    rejected(lambda: validate_canary("feature-unsafe-profile", freeze))
    rejected(lambda: validate_canary("freeze-unsafe-profile", safe))
    print("canary freeze lane is manifest-only 1056/104/208 with 13 surfaces: OK")
    # The manifest-only typed call needs its own killing test: a
    # counter-neutral label swap on the freeze fixture must reject at the
    # typed layer (deleting the manifest-only partition call greens
    # everything else).
    frozen_bad = copy.deepcopy(freeze)
    frozen_surfaces = frozen_bad["evidence"]["surfaces"]
    first = next(
        row for row in frozen_surfaces if row["source"] == "interface[0] exact_standard"
    )
    second = next(
        row for row in frozen_surfaces if row["source"] == "interface[1] exact_standard"
    )
    first["source"], second["source"] = second["source"], first["source"]
    require(
        surface_signature(frozen_bad["evidence"])
        == surface_signature(freeze["evidence"]),
        "freeze typed-check mutation is not counter-neutral",
    )
    settle_fixture_verdict(frozen_bad)
    try:
        validate_canary("freeze-unsafe-profile", frozen_bad)
    except AssertionError as error:
        require(
            str(error).startswith("canary manifest surface "),
            f"freeze mutation rejected by another layer: {error}",
        )
    else:
        raise AssertionError("freeze typed check missed the swapped labels")
    print("canary freeze typed partition rejects counter-neutral mislabels: OK")
    # The derived manifest content, pinned directly: interface[12]'s
    # anonymous page-edge name is refused under provider-scoped read_name,
    # so it corroborates (known_prefix, 104) instead of reading exact.
    require(
        VERSION_SURFACES
        == Counter(
            {
                ("full", 68): 2,
                ("full", 92): 2,
                ("full", 104): 1,
                ("known_prefix", 68): 2,
                ("known_prefix", 92): 2,
                ("known_prefix", 104): 3,
                ("not_walked", 0): 1,
            }
        ),
        "the derived matrix manifest content drifted",
    )
    require(MATRIX_VENDOR_INTERFACES == 1, "the matrix vendor count drifted")
    for shape in (
        VERSION_SHAPE_MANIFEST_ONLY,
        VERSION_SHAPE_SCANNED,
        VERSION_SHAPE_SCANNED_IA32,
    ):
        require(
            (shape[0], shape[1], shape[2], shape[4], shape[5])
            == (1056, 104, 208, MATRIX_VENDOR_INTERFACES, "ok"),
            "a version shape tuple drifted from the matrix observation counts",
        )
    require(
        [source for source, _, _, _ in MATRIX_MANIFEST_RECORDS].count(
            "legacy_function_list"
        )
        == 1
        and all(
            f"interface[{index}]" not in source
            for source, _, _, _ in MATRIX_MANIFEST_RECORDS
            for index in (9,)
        ),
        "the derived matrix records lost their shape",
    )
    for probed, wanted in (
        ((2, 40), ("full", 68)),
        ((2, 41), None),
        ((3, 0), ("full", 92)),
        ((3, 1), ("full", 92)),
        ((3, 2), ("full", 104)),
        ((3, 9), ("known_prefix", 104)),
        ((4, 0), None),
    ):
        require(
            _matrix_select_standard(probed) == wanted,
            f"the select mirror drifted at {probed}",
        )
    print("canary matrix derivation pins its thirteen rows and vendor: OK")
    # Interface[4] (exact 3.9) is known_prefix, deterministically: the
    # single-process helper reads the filled version before any walk, and
    # 3.9 selects the known prefix. The producer twin pins this at
    # crates/discover/tests/version_matrix.rs; the oracle twin pins the
    # derived record plus a counter-neutral relabel kill below.
    require(
        [record for record in MATRIX_MANIFEST_RECORDS if record[0].startswith("interface[4] ")]
        == [("interface[4] exact_standard", "known_prefix", "ok", 104)],
        "the derived interface[4] record drifted",
    )

    def surface_by_source(document, source):
        rows = [
            row
            for row in document["evidence"]["surfaces"]
            if row["source"] == source
        ]
        require(len(rows) == 1, f"fixture lost its {source} row")
        return rows[0]

    # Counter-neutral mutations: the (walk, functions) multiset is
    # unchanged, so the count backstop passes and only the exact typed
    # partition rejects. Each proves the typed check adds power.
    neutral_mutations = []
    neutral_mutations.append("swap corroborated [6]/[7] sources")
    neutral_mutations.append("swap exact [0]/[1] sources")
    neutral_mutations.append("relabel exact [4] as corroborated")
    neutral_mutations.append("relabel corroborated [12] as exact")
    neutral_mutations.append("surface the deceptive interface[9]")
    neutral_mutations.append("relabel a scan table suffix version")
    neutral_mutations.append("attribute a scan table to another object")
    for label in neutral_mutations:
        bad = copy.deepcopy(safe)
        surfaces = bad["evidence"]["surfaces"]
        if label.startswith("swap"):
            first, second = (
                ("interface[6] corroborated_standard_prefix",
                 "interface[7] corroborated_standard_prefix")
                if "[6]" in label
                else ("interface[0] exact_standard", "interface[1] exact_standard")
            )
            left = surface_by_source(bad, first)
            right = surface_by_source(bad, second)
            left["source"], right["source"] = right["source"], left["source"]
        elif label.startswith("relabel exact"):
            surface_by_source(
                bad, "interface[4] exact_standard"
            )["source"] = "interface[4] corroborated_standard_prefix"
        elif label.startswith("relabel corroborated"):
            surface_by_source(
                bad, "interface[12] corroborated_standard_prefix"
            )["source"] = "interface[12] exact_standard"
        elif label.startswith("surface the deceptive"):
            surface_by_source(
                bad, "interface[10] corroborated_standard_prefix"
            )["source"] = "interface[9] corroborated_standard_prefix"
        elif label.startswith("attribute a scan table"):
            row = next(
                row
                for row in surfaces
                if row["source"].endswith(" table 2.40")
            )
            row["source"] = "/evil/not-the-observed-provider.so table 2.40"
        else:
            row = next(
                row
                for row in surfaces
                if row["source"].endswith(" table 2.40")
            )
            row["source"] = row["source"].removesuffix("2.40") + "2.41"
        require(
            surface_signature(bad["evidence"])
            == surface_signature(safe["evidence"]),
            f"typed-check mutation is not counter-neutral: {label}",
        )
        settle_fixture_verdict(bad)
        try:
            validate_canary("default-safe-profile", bad)
        except AssertionError as error:
            require(
                str(error).startswith("canary manifest surface ")
                or str(error).startswith("canary scan table "),
                f"typed-check mutation rejected by another layer: {label}: {error}",
            )
        else:
            raise AssertionError(f"typed check missed: {label}")
    print("canary typed partition rejects counter-neutral mislabels: OK")
    # Typed-layer strictness: counter-neutral shape violations the
    # backstop cannot see (it ignores keys, labels and float equality).
    for label, mutate in (
        (
            "extra surface key",
            lambda d: surface_by_source(
                d, "interface[0] exact_standard"
            ).update(extra_key=1),
        ),
        (
            "float function count",
            lambda d: surface_by_source(
                d, "interface[0] exact_standard"
            ).update(functions=68.0),
        ),
        (
            "untyped surface source",
            lambda d: surface_by_source(
                d, "interface[0] exact_standard"
            ).update(source=123),
        ),
    ):
        bad = copy.deepcopy(safe)
        mutate(bad)
        settle_fixture_verdict(bad)
        try:
            validate_canary("default-safe-profile", bad)
        except AssertionError as error:
            require(
                # Typed boundary is first-touch for shape mutations.
                str(error).startswith("evidence-boundary: "),
                f"strictness mutation rejected by another layer: {label}: {error}",
            )
        else:
            raise AssertionError(f"typed strictness missed: {label}")
    print("canary typed records are strict: OK")
    # Fix4 lane-owned kills: direct inner calls bypassing the entry
    # boundary (entry-level equivalents die at the boundary instead).
    junked_scan = copy.deepcopy(safe["evidence"])
    junked_scan["discovery"][0]["tables"][0]["junk"] = 1
    rejected(lambda: version_canary_scan_shape(junked_scan, 64))
    print("canary scan shape refuses a junk-key table directly: OK")
    junked_surface = copy.deepcopy(safe["evidence"])
    junked_surface["surfaces"][0]["junk"] = 1
    _surfaces, _wanted, scan_records = version_canary_scan_shape(
        copy.deepcopy(safe["evidence"]), 64)
    rejected(lambda: exact_canary_surface_records(
        junked_surface, MATRIX_MANIFEST_RECORDS, scan_records))
    print("canary surface records refuse a junk-key surface directly: OK")
    # Backstop regression pins (kept honest: these reject before the typed
    # layer runs). The vendor values pin the derived vendor count through
    # the shared shape check.
    for mutate in (
        lambda d: d["evidence"].update(vendor_interfaces=0),
        lambda d: d["evidence"].update(vendor_interfaces=2),
        lambda d: surface_by_source(
            d, "interface[3] exact_standard"
        ).update(acquisition="absent"),
    ):
        bad = copy.deepcopy(safe)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: validate_canary("default-safe-profile", bad))
    print("canary vendor count and acquisition stay pinned: OK")
    bad = copy.deepcopy(safe)
    bad["evidence"]["unregistered_mechanisms"] = 3
    rejected(lambda: validate_canary("default-safe-profile", bad))
    print("canary safe exact allowances: OK")

    unsafe = document_fixture(copy.deepcopy(version), privacy="unsafe-unvalidated-metadata")
    unsafe["evidence"].update(UNSAFE_ALLOWANCES)
    settle_fixture_verdict(unsafe)
    validate_canary("feature-unsafe-profile", unsafe)
    bad = copy.deepcopy(unsafe)
    bad["evidence"]["shape_decode_failures"] = 1
    rejected(lambda: validate_canary("feature-unsafe-profile", bad))
    print("canary unsafe exact allowances: OK")

    aggregate = document_fixture(
        copy.deepcopy(version),
        schema=METRICS_SCHEMA,
        mode="metrics",
        privacy="aggregate-only",
    )
    aggregate["functions"] = function_items([(["C_GetInterfaceList"], 28)])
    validate_canary("aggregate-only-metrics", aggregate)
    bad = copy.deepcopy(aggregate)
    bad["functions"][0]["calls"] = 24
    rejected(lambda: validate_canary("aggregate-only-metrics", bad))
    print("canary aggregate exact baseline: OK")

    owned_aggregate = copy.deepcopy(aggregate)
    owned_aggregate["functions"] = function_items([(["C_GetInterfaceList"], 30)])
    owned_aggregate["evidence"]["child_still_running"] = True
    owned_aggregate["evidence"]["handoff_child_pid"] = 123
    owned_aggregate["evidence"]["run_tree_handed_back"] = 0
    owned_aggregate["evidence"]["scheduling"]["phase_mono_ns"] = {
        "attach_mono_ns": 1, "loop_start_mono_ns": 2,
        "loop_end_mono_ns": 3, "loop_end_reason": "expiry",
    }
    # An owned lane publishes no skip (ee51d14): `p11scope run` attempts
    # initial-set discovery, and the empty timing catalog leaves it
    # unproven, stated once in loader_discovery.
    owned_aggregate["evidence"]["skipped"] = []
    owned_aggregate["evidence"]["loader_discovery"] = loader_discovery_fixture(
        strategies__debug_state_every_hit=1,
        initial_set_timing__unproven=1,
        initial_set_capture__none=1,
    )
    settle_fixture_verdict(owned_aggregate)
    for lane in ("owned-default-metrics", "owned-feature-metrics"):
        validate_canary(lane, owned_aggregate)
        for calls in (28, 29, 31):
            bad = copy.deepcopy(owned_aggregate)
            bad["functions"][0]["calls"] = calls
            rejected(lambda bad=bad, lane=lane: validate_canary(lane, bad))
        for mutate in (
            lambda d: d["evidence"].pop("child_still_running"),
            lambda d: d["evidence"].update(child_still_running=False, handoff_child_pid=None),
            lambda d: d["evidence"].update(handoff_child_pid=None),
            lambda d: d["evidence"]["scheduling"]["phase_mono_ns"].update(loop_end_reason="target_exit"),
            lambda d: d["evidence"].update(
                pause="sigstop", pause_attempts=1, pause_confirmed=1),
            # The initial-set gap must be stated, exactly once, in
            # loader_discovery: an owned run that reports it nowhere left
            # its initial-set attempt unreported. (The skip ceiling — at
            # most one retained refusal — is covered below.)
            lambda d: d["evidence"]["loader_discovery"].update(
                initial_set_capture={"eligible": 0, "none": 0, "pause_protected": 0}),
            lambda d: d["evidence"]["loader_discovery"].update(
                initial_set_capture={"eligible": 0, "none": 0, "pause_protected": 1}),
            lambda d: d["evidence"]["loader_discovery"]["initial_set_timing"].update(
                unproven=0, pause_protected=1),
            lambda d: d["evidence"].update(skipped=[
                {"name": DISCOVERY_SUBJECT, "reason": TABLE_UNAVAILABLE}]),
        ):
            bad = copy.deepcopy(owned_aggregate)
            mutate(bad)
            settle_fixture_verdict(bad)
            rejected(lambda bad=bad, lane=lane: validate_canary(lane, bad))
    external_owned = copy.deepcopy(aggregate)
    external_owned["evidence"]["child_still_running"] = False
    rejected(lambda: validate_canary("aggregate-only-metrics", external_owned))
    print("canary owned aggregate exact30 run contract: OK")

    # A retained P-2 bracket refusal publishes as the categorical skip:
    # any lane may carry one. Anything else — a second skip, or any
    # non-categorical item — still fails.
    owned_refusal = copy.deepcopy(owned_aggregate)
    owned_refusal["evidence"]["skipped"] = [dict(CANARY_DISCOVERY_SKIP)]
    settle_fixture_verdict(owned_refusal)
    for lane in ("owned-default-metrics", "owned-feature-metrics"):
        validate_canary(lane, owned_refusal)
    safe_refusal = copy.deepcopy(safe)
    safe_refusal["evidence"]["skipped"] = [dict(CANARY_DISCOVERY_SKIP)]
    settle_fixture_verdict(safe_refusal)
    validate_canary("default-safe-profile", safe_refusal)
    for lane, doc, extras in (
        ("owned-default-metrics", owned_aggregate, 2),
        ("default-safe-profile", safe, 2),
    ):
        for mutate in (
            lambda d, n=extras: d["evidence"].update(skipped=[
                dict(CANARY_DISCOVERY_SKIP) for _ in range(n)]),
            lambda d: d["evidence"].update(skipped=[
                dict(CANARY_DISCOVERY_SKIP), dict(DISCOVERY_SKIP)]),
        ):
            bad = copy.deepcopy(doc)
            mutate(bad)
            settle_fixture_verdict(bad)
            rejected(lambda bad=bad, lane=lane: validate_canary(lane, bad))
    bad = copy.deepcopy(safe)
    bad["evidence"]["skipped"] = [dict(DISCOVERY_SKIP)]
    rejected(lambda: validate_canary("default-safe-profile", bad))
    print("canary retained-refusal skip shapes: OK")

    # Retired version skip (RED-first, owner-approved 2026-09-27): the
    # scanner walks every 2.x/3.x version word it can see as its known
    # prefix and emits no version skip at all — the F-14 disclosure
    # machinery is gone from the product. Any `{discovery subject,
    # unsupported ...}` item on a canary lane is a resurrected emission
    # and fails closed, even beside a manifest [3,9] table (which the
    # LP64 scan never reaches: it lives past the file-backed page tail
    # in anonymous .bss). Safe lanes carry no discovery skip at all;
    # categorical bounds are unchanged.
    retired = {"name": DISCOVERY_SUBJECT, "reason": UNSUPPORTED_TABLE_VERSION}
    bare = copy.deepcopy(safe)
    bare["evidence"]["skipped"] = []
    settle_fixture_verdict(bare)
    validate_canary("default-safe-profile", bare)
    for skipped in (
        [dict(retired)],
        [dict(retired) for _ in range(2)],
        [dict(retired), dict(DISCOVERY_SKIP)],
        [dict(CANARY_DISCOVERY_SKIP), dict(retired)],
    ):
        bad = copy.deepcopy(safe)
        bad["evidence"]["skipped"] = skipped
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: validate_canary("default-safe-profile", bad))
    bare_discovery = {"discovery": safe["evidence"]["discovery"], "skipped": []}
    require(
        exact_canary_discovery_skips(bare_discovery) == 0,
        "a scanned [3,9] module with no skip is the clean shape",
    )
    resurrected = {
        "discovery": safe["evidence"]["discovery"], "skipped": [dict(retired)],
    }
    rejected(
        lambda resurrected=resurrected: exact_canary_discovery_skips(resurrected)
    )
    for skipped in (
        [dict(retired)],
        [dict(CANARY_DISCOVERY_SKIP), dict(retired)],
        [dict(CANARY_DISCOVERY_SKIP), dict(CANARY_DISCOVERY_SKIP), dict(retired)],
    ):
        bad = copy.deepcopy(owned_aggregate)
        bad["evidence"]["skipped"] = skipped
        settle_fixture_verdict(bad)
        for lane in ("owned-default-metrics", "owned-feature-metrics"):
            rejected(lambda bad=bad, lane=lane: validate_canary(lane, bad))
    print("canary retired version skip fails closed: OK")

    induced = {}
    g1 = evidence_fixture(G1_SURFACES, sources=("scan", "manifest"))
    # True G1 provenance per the discover manifest over provider.c: legacy
    # and v30 interface walks, the null-list interface with nothing walked,
    # and one scan walk per provider table (vendor index 1 has no surface).
    g1_path = g1["discovery"][0]["path"]
    for surface, source in zip(g1["surfaces"], [
        "legacy_function_list",
        f"{g1_path} table 2.40",
        "interface[0] exact_standard",
        f"{g1_path} table 3.0",
        "interface[2] exact_standard",
    ]):
        surface["source"] = source
    g1.update(
        table_entries=161,
        slots=93,
        attached_probes=186,
        vendor_interfaces=1,
        interface_list="ok",
        aliased=[["C_CancelFunction", "C_WaitForSlotEvent"]],
        skipped=[{"name": "C_GetFunctionStatus", "reason": "null pointer"}] * 2,
    )
    induced["G1"] = document_fixture(g1)
    g2 = evidence_fixture(LEGACY_SURFACES + LEGACY_SURFACES, sources=("scan", "manifest"))
    # Corroborated single-table lanes scan exactly what clean corroborated
    # scans: one legacy walk plus one 2.40 table walk under the same path.
    g2["surfaces"][0]["source"] = f"{g2['discovery'][0]['path']} table 2.40"
    g2.update(
        table_entries=68,
        slots=2,
        attached_probes=4,
        in_flight_at_end=1,
        aliased=[[f"C_Alias_{index}" for index in range(67)]],
    )
    induced["G2"] = document_fixture(g2)
    g3 = evidence_fixture(LEGACY_SURFACES + LEGACY_SURFACES, sources=("scan", "manifest"))
    # Same corroborated single-table shape as G2 (legacy plus 2.40 walks).
    g3["surfaces"][0]["source"] = f"{g3['discovery'][0]['path']} table 2.40"
    g3.update(
        table_entries=68,
        slots=68,
        attached_probes=136,
        event_loss=1,
        unmatched_closes=1,
        # The one lost event dropped while the capture loop ran, before the
        # detach window opened.
        scheduling=scheduling_fixture(capture_event_loss=1),
    )
    induced["G3"] = document_fixture(g3)
    induced["G3"]["functions"] = function_items(
        [([name], calls) for name, calls in G3_COUNTS.items()]
    )
    g4 = copy.deepcopy(version)
    g4.update(in_flight_at_end=9, start_insert_failures=8)
    induced["G4"] = document_fixture(g4)
    g5 = copy.deepcopy(version)
    g5.update(rv_update_failures=9, unregistered_mechanisms=6, async_orphans=1)
    induced["G5"] = document_fixture(g5)
    induced["G5"]["functions"] = function_items([(["C_Initialize"], 11)])
    for lane, document in induced.items():
        validate_induced(lane, document)
        bad = copy.deepcopy(document)
        bad["evidence"]["malformed_records"] = 1
        rejected(lambda lane=lane, bad=bad: validate_induced(lane, bad))
        print(f"induced {lane} exact allowances: OK")
    # G4/G5 share the canary's typed partition: a counter-neutral
    # interface relabel must reject at the typed layer on each lane.
    for lane in ("G4", "G5"):
        bad = copy.deepcopy(induced[lane])
        rows = [
            row
            for row in bad["evidence"]["surfaces"]
            if row["source"] == "interface[6] corroborated_standard_prefix"
        ]
        require(len(rows) == 1, f"induced {lane} fixture lost its [6] row")
        rows[0]["source"] = "interface[6] exact_standard"
        require(
            surface_signature(bad["evidence"])
            == surface_signature(induced[lane]["evidence"]),
            f"induced {lane} typed-check mutation is not counter-neutral",
        )
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("canary manifest surface "),
                f"induced {lane} mutation rejected by another layer: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} typed check missed the relabel")
        print(f"induced {lane} typed partition rejects counter-neutral mislabels: OK")
    # G4/G5 share the exact table evidence too: a missing or mis-versioned
    # scan table with intact surfaces must reject at the table-signature
    # layer on each lane.
    for lane, operation, past in (
        ("G4", "remove", "removed"),
        ("G4", "misversion", "misversioned"),
        ("G5", "remove", "removed"),
        ("G5", "misversion", "misversioned"),
    ):
        bad = copy.deepcopy(induced[lane])
        tables = bad["evidence"]["discovery"][0]["tables"]
        victim = next(
            table
            for table in tables
            if table["source"] == "scan" and table["version"] == [3, 0]
        )
        if operation == "remove":
            tables.remove(victim)
        else:
            victim["version"] = [3, 2]
        require(
            surface_signature(bad["evidence"])
            == surface_signature(induced[lane]["evidence"]),
            f"induced {lane} table mutation is not surface-neutral",
        )
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("unexpected discovery tables"),
                f"induced {lane} table mutation rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the {past} scan table")
        print(f"induced {lane} rejects the {past} scan table row: OK")
    # Full-row kills: a malformed scan row (untyped linkage, Counter and
    # multiset intact) must fail at the typed row layer, and an extra scan
    # row (surfaces intact) must fail at the table signature.
    for lane in ("G4", "G5"):
        bad = copy.deepcopy(induced[lane])
        victim = next(
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "scan" and table["version"] == [3, 0]
        )
        victim["linkage"] = None
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                # The typed boundary is first-touch for shape
                # mutations (the discovery overlay restores the
                # pre-fix5 table-row shape).
                str(error).startswith("evidence-boundary: "),
                f"induced {lane} malformed row rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the malformed row")
        print(f"induced {lane} rejects the malformed scan table row: OK")
        bad = copy.deepcopy(induced[lane])
        tables = bad["evidence"]["discovery"][0]["tables"]
        tables.append(
            dict(
                next(
                    table
                    for table in tables
                    if table["source"] == "scan" and table["version"] == [3, 0]
                )
            )
        )
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("unexpected discovery tables"),
                f"induced {lane} extra row rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the extra row")
        print(f"induced {lane} rejects the extra scan table row: OK")
    # Domain kills: file offsets outside u64 fail in the row parser.
    for lane in ("G4", "G5"):
        for label, offset in (("negative", -4096), ("overflow", 1 << 64)):
            bad = copy.deepcopy(induced[lane])
            victim = next(
                table
                for table in bad["evidence"]["discovery"][0]["tables"]
                if table["source"] == "scan"
            )
            victim["file_offset"] = offset
            settle_fixture_verdict(bad)
            try:
                validate_induced(lane, bad)
            except AssertionError as error:
                require(
                    # Typed boundary is first-touch for shape
                    # mutations (the discovery overlay restores the
                    # pre-fix5 table-row shape).
                    str(error).startswith("evidence-boundary: "),
                    f"induced {lane} {label} offset rejected elsewhere: {error}",
                )
            else:
                raise AssertionError(f"induced {lane} missed the {label} offset")
            print(f"induced {lane} rejects the {label} file offset: OK")
    # Order kills: the producer emits the scan block (offset ascending)
    # then the manifest block; same-key swaps and cross-source inversions
    # fail.
    for lane in ("G4", "G5"):
        bad = copy.deepcopy(induced[lane])
        tables = bad["evidence"]["discovery"][0]["tables"]
        first = next(
            table for table in tables if table["source"] == "scan"
        )
        second = next(
            table
            for table in tables
            if table["source"] == "scan" and table is not first
        )
        first["file_offset"], second["file_offset"] = (
            second["file_offset"],
            first["file_offset"],
        )
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("matrix scan tables not in offset order"),
                f"induced {lane} swapped offsets rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the swapped offsets")
        print(f"induced {lane} rejects swapped scan offsets: OK")
        bad = copy.deepcopy(induced[lane])
        tables = bad["evidence"]["discovery"][0]["tables"]
        scan = [table for table in tables if table["source"] == "scan"]
        manifest = [table for table in tables if table["source"] == "manifest"]
        tables[:] = manifest + scan
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                "misordered across sources" in str(error),
                f"induced {lane} inversion rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the inverted order")
        print(f"induced {lane} rejects the inverted table order: OK")
        bad = copy.deepcopy(induced[lane])
        tables = bad["evidence"]["discovery"][0]["tables"]
        scan = [table for table in tables if table["source"] == "scan"]
        manifest_at = next(
            i for i, table in enumerate(tables) if table["source"] == "manifest"
        )
        tables[manifest_at - 1], tables[manifest_at - 2] = (
            tables[manifest_at - 2],
            tables[manifest_at - 1],
        )
        require(
            len(scan) == 3 and scan[0] is not tables[manifest_at - 1],
            f"induced {lane} fixture lost its scan order",
        )
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("matrix scan tables differ"),
                f"induced {lane} reordered scans rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the reordered scans")
        print(f"induced {lane} rejects reordered scan tables: OK")
    # Per-assertion kills for the typed row rules: manifest linkage and
    # offset fields, baseline linkage sets, baseline agreement values.
    for lane in ("G4", "G5"):
        bad = copy.deepcopy(induced[lane])
        victim = next(
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "manifest"
        )
        victim["linkage"] = "heuristic"
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("matrix manifest tables differ"),
                f"induced {lane} manifest linkage rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the manifest linkage")
        print(f"induced {lane} rejects manifest linkage drift: OK")
        bad = copy.deepcopy(induced[lane])
        victim = next(
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "manifest"
        )
        victim["file_offset"] = 0
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("matrix manifest tables differ"),
                f"induced {lane} manifest offset rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the manifest offset")
        print(f"induced {lane} rejects manifest offset drift: OK")
        bad = copy.deepcopy(induced[lane])
        victim = next(
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "scan" and table["version"] == [2, 40]
        )
        victim["linkage"] = "live_return"
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("matrix scan table has unallowed linkage"),
                f"induced {lane} baseline linkage rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the baseline linkage")
        print(f"induced {lane} rejects baseline linkage drift: OK")
        bad = copy.deepcopy(induced[lane])
        victim = next(
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "scan" and table["version"] == [2, 40]
        )
        victim["exports_agreeing"] = 2
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("matrix scan table has wrong export agreement"),
                f"induced {lane} baseline agreement rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the baseline agreement")
        print(f"induced {lane} rejects baseline agreement drift: OK")
        bad = copy.deepcopy(induced[lane])
        victim = next(
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "scan"
        )
        victim["file_offset"] = 4097
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("matrix scan tables misaligned"),
                f"induced {lane} misaligned offset rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the misaligned offset")
        print(f"induced {lane} rejects misaligned scan offsets: OK")
        bad = copy.deepcopy(induced[lane])
        scans = [
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "scan"
        ]
        scans[1]["file_offset"] = scans[0]["file_offset"] + 8
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("matrix scan tables overlap"),
                f"induced {lane} overlapping offset rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the overlapping offset")
        print(f"induced {lane} rejects overlapping scan offsets: OK")
        bad = copy.deepcopy(induced[lane])
        victim = next(
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "scan"
        )
        victim["file_offset"] = None
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                str(error).startswith("matrix scan tables lack file offsets"),
                f"induced {lane} missing offset rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the missing offset")
        print(f"induced {lane} rejects missing scan offsets: OK")
        bad = copy.deepcopy(induced[lane])
        victim = next(
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "scan"
        )
        victim["version"] = [3]
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                # Typed boundary is first-touch for shape
                # mutations (the discovery overlay restores the
                # pre-fix5 table-row shape).
                str(error).startswith("evidence-boundary: "),
                f"induced {lane} malformed version rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the malformed version")
        print(f"induced {lane} rejects malformed scan versions: OK")
        bad = copy.deepcopy(induced[lane])
        victim = next(
            table
            for table in bad["evidence"]["discovery"][0]["tables"]
            if table["source"] == "scan"
        )
        victim["junk"] = 1
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            require(
                # Typed boundary is first-touch for shape
                # mutations (the discovery overlay closes the
                # pre-fix5 table-row shape).
                str(error).startswith("evidence-boundary: "),
                f"induced {lane} extra key rejected elsewhere: {error}",
            )
        else:
            raise AssertionError(f"induced {lane} missed the extra key")
        print(f"induced {lane} rejects extra scan row keys: OK")

    # A null version must be refused, not crash tuple() in the signature:
    # only AssertionError is caught, so a TypeError would fail the self-test.
    bad = copy.deepcopy(induced["G4"])
    victim = next(
        table
        for table in bad["evidence"]["discovery"][0]["tables"]
        if table["source"] == "scan"
    )
    victim["version"] = None
    settle_fixture_verdict(bad)
    try:
        validate_induced("G4", bad)
    except AssertionError as error:
        require(
            # Typed boundary is first-touch for shape
            # mutations (the discovery overlay restores the
            # pre-fix5 table-row shape).
            str(error).startswith("evidence-boundary: "),
            f"induced G4 null version rejected elsewhere: {error}",
        )
    else:
        raise AssertionError("induced G4 missed the null version")
    print("induced G4 refuses null scan versions: OK")
    bad = copy.deepcopy(induced["G4"])
    victim = next(
        table
        for table in bad["evidence"]["discovery"][0]["tables"]
        if table["source"] == "scan"
    )
    victim["entries"] = 2**64
    settle_fixture_verdict(bad)
    try:
        validate_induced("G4", bad)
    except AssertionError as error:
        require(
            # Typed boundary is first-touch for shape
            # mutations (the discovery overlay restores the
            # pre-fix5 u64 ceilings).
            str(error).startswith("evidence-boundary: "),
            f"induced G4 overflowing entries rejected elsewhere: {error}",
        )
    else:
        raise AssertionError("induced G4 missed the overflowing entries")
    print("induced G4 rejects overflowing scan entries: OK")
    bad = copy.deepcopy(induced["G4"])
    victim = next(
        table
        for table in bad["evidence"]["discovery"][0]["tables"]
        if table["source"] == "scan"
    )
    victim["exports_agreeing"] = -1
    settle_fixture_verdict(bad)
    try:
        validate_induced("G4", bad)
    except AssertionError as error:
        require(
            # Typed boundary is first-touch for shape
            # mutations (the discovery overlay restores the
            # pre-fix5 u64 ceilings).
            str(error).startswith("evidence-boundary: "),
            f"induced G4 negative agreement rejected elsewhere: {error}",
        )
    else:
        raise AssertionError("induced G4 missed the negative agreement")
    print("induced G4 rejects negative scan agreement: OK")
    bad = copy.deepcopy(induced["G4"])
    tables = bad["evidence"]["discovery"][0]["tables"]
    victim = next(table for table in tables if table["source"] == "scan")
    tables.remove(victim)
    settle_fixture_verdict(bad)
    try:
        validate_induced("G4", bad)
    except AssertionError as error:
        require(
            str(error).startswith("unexpected discovery tables"),
            f"induced G4 missing table rejected elsewhere: {error}",
        )
    else:
        raise AssertionError("induced G4 missed the missing table")
    print("induced G4 rejects a missing scan table: OK")
    # The (3,0) row is live in both linkages: a heuristic positive keeps
    # the allowed set honest (removing the member must fail this).
    heuristic = copy.deepcopy(induced["G4"])
    next(
        table
        for table in heuristic["evidence"]["discovery"][0]["tables"]
        if table["source"] == "scan" and table["version"] == [3, 0]
    )["linkage"] = "heuristic"
    validate_induced("G4", heuristic)
    print("induced G4 accepts a heuristic (3,0) row: OK")
    # White-box caller guards: a baseline escaping the row contract, or
    # an unknown extras mode, must fail at the seam, not downstream.
    try:
        exact_matrix_table_rows(
            induced["G4"]["evidence"], VERSION_TABLES_SCANNED,
            scan_baseline=[((9, 9), 9)], word=8, extras=None,
        )
    except AssertionError as error:
        require(
            str(error).startswith("matrix scan baseline escapes"),
            f"escaping baseline died elsewhere: {error}",
        )
    else:
        raise AssertionError("escaping scan baseline was accepted")
    print("matrix tables refuse an escaping scan baseline: OK")
    # Fix4 lane-owned kills (direct inner calls bypass the entry
    # boundary on purpose; each is the only cover for its guard).
    g4_scan_table = next(
        table
        for table in induced["G4"]["evidence"]["discovery"][0]["tables"]
        if table["source"] == "scan"
    )
    for shape, mutate in (
        ("junk key", lambda t: t.update(junk=1)),
        ("short version", lambda t: t.update(version=[3])),
        ("null linkage", lambda t: t.update(linkage=None)),
        ("negative offset", lambda t: t.update(file_offset=-1)),
    ):
        bad_table = copy.deepcopy(g4_scan_table)
        mutate(bad_table)
        rejected(lambda: exact_table_row(bad_table))
    print("matrix table rows refuse malformed rows directly: OK")
    junked_matrix = copy.deepcopy(induced["G4"]["evidence"])
    next(
        table
        for table in junked_matrix["discovery"][0]["tables"]
        if table["source"] == "scan"
    )["junk"] = 1
    rejected(lambda: exact_matrix_table_rows(
        junked_matrix, VERSION_TABLES_SCANNED,
        scan_baseline=[((2, 40), 68), ((2, 40), 68), ((3, 0), 92)],
        word=8, extras=None))
    print("matrix table rows refuse a junk-key row directly: OK")
    try:
        exact_matrix_table_rows(
            induced["G4"]["evidence"], VERSION_TABLES_SCANNED,
            scan_baseline=[((2, 40), 68), ((2, 40), 68), ((3, 0), 92)],
            word=8, extras="bogus",
        )
    except AssertionError as error:
        require(
            str(error).startswith("unknown scan extras mode"),
            f"bogus extras mode died elsewhere: {error}",
        )
    else:
        raise AssertionError("bogus scan extras mode was accepted")
    print("matrix tables refuse an unknown scan extras mode: OK")
    # Induced head guards: lane, capture shape, modules, sources,
    # corroboration, and the lane counter stages. A message pins the
    # guard; None means the removal accepts, so any refusal kills.
    try:
        validate_induced("G9", induced["G4"])
    except AssertionError as error:
        require(
            str(error).startswith("unknown induced lane"),
            f"unknown lane died elsewhere: {error}",
        )
    else:
        raise AssertionError("unknown induced lane was accepted")
    print("induced lanes refuse an unknown lane: OK")
    for name, lane, mutate, message in (
        ("schema", "G4",
         lambda d: d.update(schema="metrics"), None),
        ("mode", "G4",
         lambda d: d["capture"].update(mode="trace"),
         # Dies at the boundary: the product schema enums capture.mode.
         "evidence-boundary: $.capture.mode: value 'trace'"),
        ("privacy", "G4",
         lambda d: d["capture"].update(privacy_mode="unsafe-unvalidated-metadata"),
         "'privacy_mode': 'unsafe-unvalidated-metadata'"),
        ("modules", "G4",
         lambda d: d["capture"]["modules"][0].update(path="/other/p11.so"),
         None),
        ("sources", "G4",
         lambda d: (
             d["evidence"]["discovery"].append(
                 copy.deepcopy(d["evidence"]["discovery"][0])),
             d["capture"]["modules"].append(
                 copy.deepcopy(d["capture"]["modules"][0])),
             d["evidence"].update(discovery_conflicts=2),
         ),
         "unexpected discovery sources"),
        ("corroboration", "G4",
         lambda d: (
             d["evidence"]["discovery"][0].update(corroboration=["agreed"]),
             d["evidence"].update(discovery_conflicts=0),
         ),
         "unexpected corroboration"),
        ("g4-counters", "G4",
         lambda d: d["evidence"].update(start_insert_failures=0), None),
        ("g5-counters", "G5",
         lambda d: d["evidence"].update(rv_update_failures=0), None),
        ("module-path", "G4",
         lambda d: (
             d["evidence"]["discovery"][0].update(path=123),
             d["capture"]["modules"][0].update(path=123),
         ),
         # Dies at the boundary: both identity overlays name the path.
         "evidence-boundary: $.capture.modules[0].path"),
    ):
        bad = copy.deepcopy(induced[lane])
        mutate(bad)
        settle_fixture_verdict(bad)
        try:
            validate_induced(lane, bad)
        except AssertionError as error:
            if message is not None:
                require(
                    message in str(error),
                    f"{name} violation died elsewhere: {error}",
                )
        else:
            raise AssertionError(f"{name} violation was accepted")
    print("induced head guards refuse their violations: OK")

    bad = copy.deepcopy(induced["G3"])
    bad["evidence"]["rv_update_failures"] = 1
    rejected(lambda: validate_induced("G3", bad))
    print("induced G3 rejects state-map contamination: OK")
    # Fix4 lane-owned kill for the fused drain guard: a well-typed
    # below-floor value passes the boundary and dies only fused.
    shallow_drain = copy.deepcopy(induced["G4"])
    shallow_drain["capture"]["drain_interval_ms"] = 2
    rejected(lambda: validate_induced("G4", shallow_drain))
    print("induced lanes refuse a below-floor drain interval: OK")
    # Fix4 Class B (F4): unmatched_closes=True through the G3
    # self-referential allowances. Direct exact_counters call, bypassing
    # the entry boundary on purpose: the original refuses at the u64
    # guard while the guard-removed mutant accepts.
    # Entry-level equivalents die at the boundary (matrix cases).
    g3_counters = copy.deepcopy(induced["G3"]["evidence"])
    g3_counters["unmatched_closes"] = True
    g3_allowances = {
        "event_loss": g3_counters["event_loss"],
        "unmatched_closes": g3_counters["unmatched_closes"],
    }
    rejected(lambda: exact_counters(g3_counters, g3_allowances))
    print("induced G3 refuses confused unmatched_closes at the counter: OK")

    bad = copy.deepcopy(induced["G3"])
    next(item for item in bad["functions"] if item["names"] == ["C_GenerateRandom"])["calls"] -= 1
    rejected(lambda: validate_induced("G3", bad))
    print("induced G3 exact function counts required: OK")

    bad = copy.deepcopy(induced["G5"])
    bad["functions"][0]["calls"] = 12
    rejected(lambda: validate_induced("G5", bad))
    print("induced G5 exact 11 calls and 9 RV failures: OK")

    retired_induced = {"name": DISCOVERY_SUBJECT, "reason": UNSUPPORTED_TABLE_VERSION}
    for lane in ("G4", "G5"):
        for skipped in (
            [dict(retired_induced)],
            [dict(retired_induced) for _ in range(2)],
            [dict(CANARY_DISCOVERY_SKIP)],
            [dict(retired_induced), dict(CANARY_DISCOVERY_SKIP)],
        ):
            bad = copy.deepcopy(induced[lane])
            bad["evidence"]["skipped"] = skipped
            settle_fixture_verdict(bad)
            rejected(lambda lane=lane, bad=bad: validate_induced(lane, bad))
    print("induced G4/G5 require no discovery skip: OK")

    bad = copy.deepcopy(induced["G3"])
    del bad["capture"]["ring_bytes"]
    rejected(lambda: validate_induced("G3", bad))
    bad = copy.deepcopy(induced["G3"])
    bad["capture"]["ring_bytes"] = 5000
    rejected(lambda: validate_induced("G3", bad))
    bad = copy.deepcopy(induced["G3"])
    bad["capture"]["ring_bytes"] = 2048
    rejected(lambda: validate_induced("G3", bad))
    bad = copy.deepcopy(induced["G3"])
    del bad["capture"]["drain_interval_ms"]
    rejected(lambda: validate_induced("G3", bad))
    bad = copy.deepcopy(induced["G3"])
    bad["capture"]["drain_interval_ms"] = 0
    rejected(lambda: validate_induced("G3", bad))
    bad = copy.deepcopy(induced["G3"])
    bad["capture"]["drain_interval_ms"] = "1000"
    rejected(lambda: validate_induced("G3", bad))
    print("induced lanes require disclosed ring_bytes/drain_interval_ms: OK")

    bad = copy.deepcopy(safe)
    bad["evidence"]["operation_state_imports"] = 1
    rejected(lambda: validate_canary("default-safe-profile", bad))
    print("unrelated evidence gap rejected: OK")

    terminal_capture_is_clean(copy.deepcopy(clean["evidence"]))
    for field, value in (
        ("completeness", "COMPLETE"),
        ("event_loss", 1),
        ("in_flight_at_end", 1),
        ("aliased", ["C_Sign"]),
        ("semantic_state_drops", 1),
        ("mechanism_id_overflow", 1),
        ("semantic_history_drops", 1),
        ("rv_update_failures", 1),
        ("abi_refusals", 1),
    ):
        bad = copy.deepcopy(clean["evidence"])
        bad[field] = value
        rejected(lambda bad=bad: terminal_capture_is_clean(bad))
    # U-14 through exact_common: terminal_capture_is_clean reaches the shared
    # active_slots bound through exact_common, never exact_evidence_keys — an
    # active set larger than the allocation it is drawn from is rejected.
    overflowed_common = copy.deepcopy(clean["evidence"])
    overflowed_common["active_slots"] = overflowed_common["slots"] + 1
    rejected(lambda: terminal_capture_is_clean(overflowed_common))
    # The documented informational counters are not gaps: a lane attaching mid
    # execution must still read as clean.
    for field in sorted(INFORMATIONAL_COUNTERS):
        tolerated = copy.deepcopy(clean["evidence"])
        tolerated[field] = 7
        terminal_capture_is_clean(tolerated)
    # An expected uncorroborated manifest is exact in both directions: the lane
    # that expects one must get one, and the lane that expects none must not.
    terminal_capture_is_clean(
        copy.deepcopy(manifest_only["evidence"]), uncorroborated=1
    )
    rejected(lambda: terminal_capture_is_clean(copy.deepcopy(manifest_only["evidence"])))
    rejected(
        lambda: terminal_capture_is_clean(
            copy.deepcopy(clean["evidence"]), uncorroborated=1
        )
    )
    # SG-T7B (owner ruling B): a clean lane whose drain the stop gate proved
    # is COMPLETE, and only then; PARTIAL behind a proven drain is refused.
    proven = copy.deepcopy(corroborated["evidence"])
    proven.update(drain_proven=True, verdict_detail="clean_proven", completeness="COMPLETE")
    terminal_capture_is_clean(proven)
    stale = dict(proven, completeness="PARTIAL")
    rejected(lambda: terminal_capture_is_clean(stale))
    print("terminal capture predicate is COMPLETE exactly behind a proven drain: OK")
    # DR-RETRO-C6-1: a trace truncated behind a proven drain is PARTIAL with
    # the `trace_truncated` observation cause. COMPLETE there is refused, and
    # so is a truncated record whose classes omit the cause.
    proven_trace = dict(
        copy.deepcopy(proven), privacy_mode="allowlisted", capture_aborted=None,
        final_drain=True, counters_available=True, trace_truncated=False,
        stop_quiescence={"state": "proven", "post_q_events": False, "post_q_discovery": False},
    )
    settle_fixture_verdict(proven_trace)
    require(proven_trace["verdict_detail"] == "clean_proven", "the untruncated control is clean")
    exact_terminal_verdict(proven_trace)
    truncated_trace = copy.deepcopy(proven_trace)
    truncated_trace["trace_truncated"] = True
    require(expected_terminal_completeness(truncated_trace) == "PARTIAL",
            "a truncated trace is never COMPLETE, whatever its stated classes")
    rejected(lambda: exact_terminal_verdict(truncated_trace))
    settle_fixture_verdict(truncated_trace)
    require(truncated_trace["gap_classes"]["observation"]["causes"] == ["trace_truncated"]
            and truncated_trace["verdict_detail"] == "concrete_gap",
            "trace truncation must classify as observation loss")
    rejected(lambda: exact_terminal_verdict(truncated_trace))
    truncated_trace["completeness"] = "PARTIAL"
    exact_terminal_verdict(truncated_trace)
    print("a truncated trace is PARTIAL even behind a proven drain: OK")

    # v2 discovery oracles. A document that discovered nothing, was authorized
    # by something else, refused a module, or names a provider its evidence does
    # not, is never a clean capture.
    for field, value in (
        ("discovery", []),
        ("authority", "manifest"),
        ("modules_skipped", [{"name": "/opt/x.so", "reason": "capacity"}]),
        ("scan_unavailable", "ptrace"),
        ("discovery_conflicts", 1),
        ("discovery_uncorroborated", 1),
        ("module_ambiguous", 1),
    ):
        bad = copy.deepcopy(clean["evidence"])
        bad[field] = value
        rejected(lambda bad=bad: terminal_capture_is_clean(bad))
    for digest in ("", None):
        bad = copy.deepcopy(clean["evidence"])
        bad["discovery"][0]["sha256"] = digest
        rejected(lambda bad=bad: terminal_capture_is_clean(bad))
    print("discovery evidence is required and gap-free: OK")

    fallback = copy.deepcopy(clean)
    replacement = {
        key: fallback["evidence"]["discovery"][0][key]
        for key in ("dev", "ino", "sha256")
    }
    fallback["evidence"]["manifest_object_fallbacks"] = [
        {
            "manifest": 0,
            "object": 0,
            "reason": "open_stale",
            "replacement": replacement,
        }
    ]
    fallback["evidence"]["discovery"][0]["corroboration"] = ["object_fallback"]
    fallback["evidence"]["discovery_uncorroborated"] = 1
    terminal_capture_is_clean(fallback["evidence"], uncorroborated=1)
    exact_capture_modules(fallback)

    # A stale dependency fallback has no public module/function relation. The
    # remaining module can still read as agreed, but v2 must not infer that its
    # other functions inherited manifest attestation from the dropped dependency.
    stale_dependency = copy.deepcopy(corroborated)
    stale_dependency["evidence"]["manifest_object_fallbacks"] = [
        {
            "manifest": 0,
            "object": 1,
            "reason": "open_stale",
            "replacement": replacement,
        }
    ]
    stale_dependency["evidence"]["discovery_uncorroborated"] = 1
    exact_capture_modules(stale_dependency)
    require(
        not semantic_join_eligible(
            stale_dependency["functions"][0],
            stale_dependency["evidence"]["discovery"][0],
            has_manifest_object_fallback=True,
        ),
        "any public fallback makes v2 semantic joins ineligible",
    )
    print("public fallback blocks every v2 semantic join: OK")
    for mutate in (
        lambda d: d["evidence"]["manifest_object_fallbacks"][0].update(reason="/private/path"),
        lambda d: d["evidence"]["manifest_object_fallbacks"][0]["replacement"].update(ino=999),
        lambda d: d["evidence"].update(discovery_uncorroborated=0),
        lambda d: d["evidence"]["manifest_object_fallbacks"][0].update(path="/private/p11.so"),
    ):
        bad = copy.deepcopy(fallback)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_capture_modules(bad))

    bogus_source = copy.deepcopy(fallback)
    bogus_source["evidence"]["discovery"][0]["sources"] = ["scan", "bogus"]
    rejected(lambda: exact_capture_modules(bogus_source))

    semantic_mutations = []
    bad = copy.deepcopy(clean)
    bad["evidence"]["discovery"][0]["tables"][0]["source"] = "bogus"
    semantic_mutations.append(("unknown table source", bad))
    bad = copy.deepcopy(clean)
    bad["evidence"]["discovery"][0]["corroboration"] = ["bogus"]
    semantic_mutations.append(("unknown corroboration", bad))
    bad = copy.deepcopy(manifest_only)
    bad["evidence"]["discovery"][0]["corroboration"] = ["single_source"]
    semantic_mutations.append(("manifest-only single-source outcome", bad))
    bad = copy.deepcopy(corroborated)
    bad["evidence"]["discovery"][0].update(
        corroborated=False, corroboration=["agreed"]
    )
    bad["evidence"]["discovery_uncorroborated"] = 1
    semantic_mutations.append(("agreed marked uncorroborated", bad))
    bad = copy.deepcopy(corroborated)
    bad["evidence"]["discovery"][0].update(
        corroborated=False, corroboration=["conflict"]
    )
    bad["evidence"]["discovery_conflicts"] = 1
    bad["evidence"]["discovery_uncorroborated"] = 1
    semantic_mutations.append(("conflict marked uncorroborated", bad))
    bad = copy.deepcopy(clean)
    bad["evidence"]["discovery"][0]["corroborated"] = True
    semantic_mutations.append(("corroborated without a comparable outcome", bad))
    bad = copy.deepcopy(corroborated)
    bad["evidence"]["discovery"][0]["corroboration"] = ["conflict"]
    bad["evidence"]["discovery_conflicts"] = 0
    semantic_mutations.append(("conflict counter mismatch", bad))
    # Retired by controller ruling 00:20 (v0.7.1): "scan-only complete"
    # is no longer a rejection — a layout-evidenced scan-only capture may
    # be COMPLETE. These twins pin both arms.
    evidenced_complete = copy.deepcopy(clean)
    evidenced_complete["evidence"]["completeness"] = "COMPLETE"
    exact_capture_modules(evidenced_complete)
    bare_complete = copy.deepcopy(clean)
    bare_complete["evidence"]["discovery"][0]["tables"][0].update(
        linkage="heuristic", exports_agreeing=0
    )
    bare_complete["evidence"]["completeness"] = "COMPLETE"
    rejected(lambda: exact_capture_modules(bare_complete))
    bad = copy.deepcopy(clean)
    bad["evidence"]["discovery"][0]["objects"][0]["sources"] = ["bogus"]
    semantic_mutations.append(("unknown object source", bad))
    bad = copy.deepcopy(clean)
    bad["evidence"]["discovery"][0]["corroboration"] = ["object_fallback"]
    semantic_mutations.append(("object fallback without evidence", bad))
    for label, bad in semantic_mutations:
        rejected(lambda bad=bad: exact_capture_modules(bad))
    print("semantic source/corroboration mutations are rejected: OK")

    non_hex = copy.deepcopy(fallback)
    bad_digest = "g" * 64
    non_hex["evidence"]["discovery"][0]["sha256"] = bad_digest
    non_hex["capture"]["modules"][0]["sha256"] = bad_digest
    non_hex["evidence"]["manifest_object_fallbacks"][0]["replacement"]["sha256"] = bad_digest
    for function in non_hex["functions"]:
        function["module"]["sha256"] = bad_digest
    rejected(lambda: exact_capture_modules(non_hex))

    out_of_range = copy.deepcopy(fallback)
    bad_device = [1 << 64, 1]
    out_of_range["evidence"]["discovery"][0]["dev"] = bad_device
    out_of_range["capture"]["modules"][0]["dev"] = bad_device
    out_of_range["evidence"]["manifest_object_fallbacks"][0]["replacement"]["dev"] = bad_device
    for function in out_of_range["functions"]:
        function["module"]["dev"] = bad_device
    rejected(lambda: exact_capture_modules(out_of_range))

    inherited_object_source = copy.deepcopy(fallback)
    nested = inherited_object_source["evidence"]["discovery"][0]["objects"][0]
    nested.update(dev=[8, 2], ino=12, sha256="22" * 32, sources=["manifest"])
    inherited_object_source["evidence"]["manifest_object_fallbacks"][0]["replacement"] = {
        key: nested[key] for key in ("dev", "ino", "sha256")
    }
    rejected(lambda: exact_capture_modules(inherited_object_source))

    hidden_sole_source = copy.deepcopy(fallback)
    second = copy.deepcopy(
        hidden_sole_source["evidence"]["manifest_object_fallbacks"][0]
    )
    second["manifest"] = 1
    second["object"] = 1
    hidden_sole_source["evidence"]["manifest_object_fallbacks"].append(second)
    hidden_sole_source["evidence"]["discovery_uncorroborated"] = 2
    rejected(lambda: exact_capture_modules(hidden_sole_source))
    print("manifest fallback is per object, scan-owned, bounded, and path-free: OK")

    exact_capture_modules(clean)
    for mutate in (
        lambda d: d["capture"]["modules"].clear(),
        lambda d: d["capture"]["modules"][0].update(sha256="00"),
        lambda d: d["capture"]["modules"][0].update(ino=0),
        lambda d: d["capture"]["modules"][0].update(path="/opt/other.so"),
        lambda d: d["evidence"]["discovery"].append(copy.deepcopy(MODULE_FIXTURE)),
        # Bool/uint confusion shape: refused at the typed boundary
        # (the capture-side identity call and the type-strict agreement
        # below it cover direct inner calls).
        lambda d: d["capture"]["modules"][0].update(dev=[8, True]),
        # Discovery-side confusion shapes: refused at the typed boundary
        # (the discovery-side identity call and the agreement cover
        # direct inner calls; the 4395 row re-derives per-state).
        lambda d: d["evidence"]["discovery"][0].update(dev=[8, True]),
        lambda d: d["evidence"]["discovery"][0].update(dev=[8, 1.0]),
        lambda d: d["evidence"]["discovery"][0].update(ino=4242.0),
        # Owner-identity confusion (fix4 Devin-1 repro): functions[].module
        # with bool/float identity parts. Accepted end-to-end before the
        # typed boundary (membership + tuple-key collision); refused now.
        lambda d: d["functions"][0]["module"].update(dev=[8, True]),
        lambda d: d["functions"][0]["module"].update(dev=[8, 1.0]),
        lambda d: d["functions"][0]["module"].update(ino=4242.0),
    ):
        bad = copy.deepcopy(clean)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_capture_modules(bad))
    print("capture.modules[] matches the discovery record exactly: OK")

    # Per-function attribution: to a module the document declares, or to nobody
    # with the reason stated. Nothing in between.
    for mutate in (
        lambda d: d["functions"][0]["module"].update(ino=999),
        lambda d: d["functions"][0].update(module=None, module_ambiguous=False),
        lambda d: d["functions"][0].update(module_ambiguous=True),
        lambda d: d["functions"][0]["module"].update(sha256=None),
    ):
        bad = copy.deepcopy(clean)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_capture_modules(bad))
    unattributed = copy.deepcopy(clean)
    unattributed["functions"][0].update(module=None, module_ambiguous=True)
    exact_capture_modules(unattributed)
    unowned = copy.deepcopy(clean)
    unowned["functions"][0].update(
        module=None, module_ambiguous=False, module_unresolved=True
    )
    exact_capture_modules(unowned)
    print("every count is attributed to a declared module or to nobody: OK")

    # ---- slice 1b-2 live-discovery evidence -----------------------------
    # Positive control first: the exact published shape is accepted, so every
    # rejection below is the mutation being caught and not a broken fixture.
    live = copy.deepcopy(clean)
    live["evidence"].update(
        attach_gap_ms=7,
        pause="partial",
        pause_attempts=2,
        pause_confirmed=1,
        pause_partial=1,
        # Two exact bound contexts: one ordinary `dlopen` and the owned run's
        # one pre-exec initial-set context. Each is counted once as a strategy
        # and once in its own timing group, and the initial-set one also states
        # its capture outcome — the cardinality a real aggregate always obeys.
        loader_discovery=loader_discovery_fixture(
            strategies__debug_state_every_hit=2,
            dlopen_timing__unproven=1,
            initial_set_timing__unproven=1,
            initial_set_capture__none=1,
            hits=4,
            state_read_failures=0,
        ),
    )
    exact_live_discovery_evidence(live["evidence"])
    exact_capture_modules(live)
    print("live discovery evidence positive control: OK")

    for mutate in (
        # The aggregate is closed: no key may go missing, and no key may be
        # added — an injected identity can only arrive as one of the two.
        lambda d: d["evidence"]["loader_discovery"].pop("hits"),
        lambda d: d["evidence"]["loader_discovery"].pop("state_read_failures"),
        lambda d: d["evidence"]["loader_discovery"]["strategies"].pop("unavailable"),
        lambda d: d["evidence"]["loader_discovery"]["dlopen_timing"].pop("none"),
        lambda d: d["evidence"]["loader_discovery"]["initial_set_capture"].pop("eligible"),
        lambda d: d["evidence"].pop("loader_discovery"),
        # Raw loader/pause process identity, in every new location.
        lambda d: d["evidence"]["loader_discovery"].update(pid=4242),
        lambda d: d["evidence"]["loader_discovery"].update(tid=4243),
        lambda d: d["evidence"]["loader_discovery"].update(tasks=[4242, 4243]),
        lambda d: d["evidence"]["loader_discovery"]["strategies"].update(pid=4242),
        lambda d: d["evidence"]["loader_discovery"]["dlopen_timing"].update(tid=4243),
        lambda d: d["evidence"]["loader_discovery"]["initial_set_timing"].update(
            tasks=[4242]
        ),
        lambda d: d["evidence"]["loader_discovery"]["initial_set_capture"].update(
            pid_tgid=18229209370626
        ),
        lambda d: d["evidence"].update(pause_pid=4242),
        lambda d: d["evidence"].update(pause_tasks=[4242, 4243]),
        # Loader/libc identity and proof.
        lambda d: d["evidence"]["loader_discovery"].update(
            loader="/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
        ),
        lambda d: d["evidence"]["loader_discovery"].update(libc_sha256="ab" * 32),
        lambda d: d["evidence"]["loader_discovery"].update(build_id="aabbccdd"),
        lambda d: d["evidence"]["loader_discovery"].update(proof_id=7),
        # Addresses, pointers, cookies, contexts, deltas, sentinels, markers,
        # signal records, interface bytes, and observer-owned map values.
        lambda d: d["evidence"]["loader_discovery"].update(r_debug_vaddr=0x7FFFF7FFE180),
        lambda d: d["evidence"]["loader_discovery"].update(hook_ip=0x7FFFF7FE1B00),
        lambda d: d["evidence"]["loader_discovery"].update(attach_cookie=512),
        lambda d: d["evidence"]["loader_discovery"].update(context_id=1),
        lambda d: d["evidence"]["loader_discovery"].update(delta=-4096),
        lambda d: d["evidence"]["loader_discovery"].update(absent_state_sentinel=512),
        lambda d: d["evidence"]["loader_discovery"].update(marker=0xDEADBEEF),
        lambda d: d["evidence"]["loader_discovery"].update(
            signal_record={"signal": 19, "pid": 4242}
        ),
        lambda d: d["evidence"]["loader_discovery"].update(interface_name="PKCS 11"),
        lambda d: d["evidence"]["loader_discovery"].update(
            pause_pids={"4242": 1}
        ),
        # Counts are counts: not strings, not booleans, not negative, not
        # floats, and never a second derived copy of an internal counter.
        lambda d: d["evidence"]["loader_discovery"].update(hits="4"),
        lambda d: d["evidence"]["loader_discovery"].update(hits=True),
        lambda d: d["evidence"]["loader_discovery"].update(hits=-1),
        lambda d: d["evidence"]["loader_discovery"].update(state_read_failures=1.5),
        lambda d: d["evidence"]["loader_discovery"]["strategies"].update(
            debug_state_every_hit=None
        ),
        # The pause lattice is derived, not labelled.
        lambda d: d["evidence"].update(pause="sigstop"),
        lambda d: d["evidence"].update(pause="stopped"),
        lambda d: d["evidence"].update(pause_confirmed=2),
        lambda d: d["evidence"].update(pause_attempts=0, pause="none"),
        lambda d: d["evidence"].update(pause_partial=-1),
        # A gap is a measurement or a null; never an invented zero-by-string.
        lambda d: d["evidence"].update(attach_gap_ms="7"),
        lambda d: d["evidence"].update(attach_gap_ms=-1),
        # The run-only field never appears in an ordinary capture.
        lambda d: d["evidence"].update(child_still_running=False),
        # Aggregate cardinalities: the strategy, timing, and initial-set groups
        # are one partition of the same exact bound-context set, so a count that
        # appears in one group and in no other is a fabricated context.
        lambda d: d["evidence"]["loader_discovery"]["strategies"].update(unavailable=1),
        lambda d: d["evidence"]["loader_discovery"]["dlopen_timing"].update(none=1),
        lambda d: d["evidence"]["loader_discovery"]["initial_set_capture"].update(none=2),
        # An owned run owns one child, so it has one initial-set context.
        lambda d: d["evidence"]["loader_discovery"].update(
            strategies={"debug_state_every_hit": 3, "dlopen_return": 0, "unavailable": 0},
            initial_set_timing={
                "qualified_pre_constructor": 0, "known_pre_relocation": 0,
                "unproven": 2, "none": 0,
            },
            initial_set_capture={"eligible": 0, "none": 2},
        ),
    ):
        bad = copy.deepcopy(live)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_live_discovery_evidence(bad["evidence"]))
    print("loader/pause evidence rejects every injected identity and non-count: OK")

    run_document = copy.deepcopy(live)
    run_document["evidence"]["child_still_running"] = True
    run_document["evidence"]["run_tree_handed_back"] = 2
    exact_live_discovery_evidence(run_document["evidence"], run=True)
    for mutate in (
        lambda d: d["evidence"].pop("child_still_running"),
        lambda d: d["evidence"].update(child_still_running="yes"),
        lambda d: d["evidence"].update(child_still_running=4242),
        lambda d: d["evidence"].pop("run_tree_handed_back"),
        lambda d: d["evidence"].update(run_tree_handed_back="yes"),
        lambda d: d["evidence"].update(run_tree_handed_back=True),
        lambda d: d["evidence"].update(run_tree_handed_back=-1),
    ):
        bad = copy.deepcopy(run_document)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(
            lambda bad=bad: exact_live_discovery_evidence(bad["evidence"], run=True)
        )
    print("child_still_running is a run-only boolean: OK")
    print("run_tree_handed_back is a run-only count: OK")

    # ---- module ownership relation --------------------------------------
    ownership = copy.deepcopy(live)
    ownership["evidence"]["completeness"] = "PARTIAL"
    ownership["functions"] = function_items([(["C_Sign"], 3)])
    exact_module_ownership(ownership)
    unresolved = copy.deepcopy(ownership)
    unresolved["functions"][0].update(module=None, module_unresolved=True)
    exact_module_ownership(unresolved)
    for mutate in (
        # No owner and no reason: the one shape the relation forbids.
        lambda d: d["functions"][0].update(
            module=None, module_ambiguous=False, module_unresolved=False
        ),
        # Unresolved is not two-module ambiguity, and never both.
        lambda d: d["functions"][0].update(
            module=None, module_ambiguous=True, module_unresolved=True
        ),
        # An owner cannot also be unowned.
        lambda d: d["functions"][0].update(module_unresolved=True),
        lambda d: d["functions"][0].update(module_ambiguous=True),
        lambda d: d["functions"][0].update(module_unresolved="yes"),
        lambda d: d["functions"][0].pop("module_unresolved"),
        # The row that publishes the owner relation publishes nothing else from
        # the loader/pause namespace: no internal owner key, process identity,
        # or loader identity beside the finite boolean.
        lambda d: d["functions"][0].update(loader_context=3),
        lambda d: d["functions"][0].update(owner_pid=4242),
        lambda d: d["functions"][0].update(pause_tasks=[4242, 4243]),
        lambda d: d["functions"][0]["module"].update(loader_path="/lib/ld.so"),
    ):
        bad = copy.deepcopy(ownership)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_module_ownership(bad))
    complete_but_unresolved = copy.deepcopy(unresolved)
    complete_but_unresolved["evidence"]["completeness"] = "COMPLETE"
    rejected(lambda: exact_module_ownership(complete_but_unresolved))
    print("module ownership is an exact exclusive relation and unresolved is PARTIAL: OK")
    exact_unnamed_reasons({"names": ["unknown"], "unnamed_reasons": ["heuristic_table"]})
    exact_unnamed_reasons(
        {
            "names": ["unknown"],
            "unnamed_reasons": ["heuristic_table", "selection_without_standard_proof"],
        }
    )
    exact_unnamed_reasons({"names": ["C_Sign"]})
    exact_unnamed_reasons({"names": ["unknown"]})
    for mutate in (
        lambda d: d.update(names=["C_Sign"]),
        lambda d: d.update(unnamed_reasons=[]),
        lambda d: d.update(unnamed_reasons=None),
        lambda d: d.update(unnamed_reasons=["heuristic_table", "heuristic_table"]),
        lambda d: d.update(
            unnamed_reasons=["selection_without_standard_proof", "heuristic_table"]
        ),
        lambda d: d.update(unnamed_reasons=["heuristic_table", "invented"]),
        lambda d: d.update(unnamed_reasons="heuristic_table"),
    ):
        bad = {"names": ["unknown"], "unnamed_reasons": ["heuristic_table"]}
        mutate(bad)
        rejected(lambda bad=bad: exact_unnamed_reasons(bad))
    print("unnamed_reasons is unknown-only, closed-vocabulary, sorted and unique: OK")

    # ---- active-to-empty lifecycle --------------------------------------
    # The target exited normally: links, pins and views are gone, and every
    # capture-lifetime fact is still reported. active_slots is not one of
    # those facts (U-14): a real exit retires every slot a scan-only target's
    # unpinned object held, so the exit document reports active_slots == 0
    # while slots keeps the historical allocation total.
    exited = copy.deepcopy(live)
    exited["evidence"].update(
        table_entries=68, slots=68, active_slots=0, attached_probes=136
    )
    exact_active_to_empty(exited)
    settle_fixture_verdict(exited)
    exact_metrics_schema(exited)
    for mutate in (
        lambda d: d["evidence"]["discovery"].clear(),
        lambda d: d["capture"]["modules"].clear(),
        lambda d: d["evidence"]["surfaces"].clear(),
        lambda d: d["evidence"].update(table_entries=0),
        lambda d: d["evidence"].update(slots=0),
        lambda d: d["evidence"].update(attached_probes=0),
        lambda d: d["evidence"].update(discovery_truncated=1),
        lambda d: d["evidence"].update(discovery_ring_loss=1),
        lambda d: d["evidence"].update(state_reconciliations=1),
        # active_slots == 0 (the baseline `exited` reading) is not a defect —
        # only exceeding the allocated `slots` it is drawn from is.
        lambda d: d["evidence"].update(active_slots=d["evidence"]["slots"] + 1),
        lambda d: d["functions"][0]["module"].update(ino=999),
        lambda d: d["functions"][0].update(
            module=None, module_ambiguous=False, module_unresolved=False
        ),
    ):
        bad = copy.deepcopy(exited)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_active_to_empty(bad))
    print("active-to-empty keeps its history and declares every owner: OK")

    # The same bound applies to every document, not just the active-to-empty
    # lifecycle: exact_evidence_keys (reached via exact_metrics_schema here)
    # pins it once for every lane instead of every caller repeating it.
    overflowed = copy.deepcopy(exited)
    overflowed["evidence"]["active_slots"] = overflowed["evidence"]["slots"] + 1
    rejected(lambda: exact_metrics_schema(overflowed))
    negative_active_slots = copy.deepcopy(exited)
    negative_active_slots["evidence"]["active_slots"] = -1
    rejected(lambda: exact_metrics_schema(negative_active_slots))
    # A malformed `slots` must fail with a stated reason, not a raw TypeError
    # from the `<=` comparison exact_active_slots_bound also makes.
    non_integer_slots = copy.deepcopy(exited)
    non_integer_slots["evidence"]["slots"] = "68"
    rejected(lambda: exact_metrics_schema(non_integer_slots))
    print("active_slots is accepted at 0 after an exit and bounded by slots: OK")

    # ---- consumer scheduling (Task 3.1 repair) --------------------------
    # The loss splits are identities: capture + detach shares always sum to
    # the published loss counter, so a repair that misattributes fails here.
    scheduled = copy.deepcopy(clean)
    scheduled["evidence"]["event_loss"] = 10
    scheduled["evidence"]["scheduling"] = scheduling_fixture(
        capture_event_loss=6, detach_event_loss=4,
        drain_repolls=3, sink_dropped_bytes=0,
    )
    exact_scheduling_evidence(scheduled["evidence"])
    # A fully stamped run passes: ordered stamps plus a matching reason.
    stamped = copy.deepcopy(scheduled)
    stamped["evidence"]["scheduling"]["phase_mono_ns"] = {
        "attach_mono_ns": 100, "loop_start_mono_ns": 200,
        "loop_end_mono_ns": 300, "loop_end_reason": "expiry",
    }
    exact_scheduling_evidence(stamped["evidence"])
    for mutate in (
        lambda d: d["evidence"].pop("scheduling"),
        lambda d: d["evidence"]["scheduling"].pop("sink_policy"),
        lambda d: d["evidence"]["scheduling"].pop("phase_mono_ns"),
        lambda d: d["evidence"]["scheduling"]["phase_mono_ns"].pop(
            "loop_end_reason"),
        lambda d: d["evidence"]["scheduling"]["phase_mono_ns"].update(
            loop_end_reason="timeout"),
        lambda d: d["evidence"]["scheduling"]["phase_mono_ns"].update(
            attach_mono_ns=-1),
        lambda d: d["evidence"]["scheduling"]["phase_mono_ns"].update(
            attach_mono_ns=True),
        lambda d: d["evidence"]["scheduling"]["phase_mono_ns"].update(
            attach_mono_ns=300, loop_start_mono_ns=200,
            loop_end_mono_ns=400, loop_end_reason="expiry"),
        lambda d: d["evidence"]["scheduling"]["phase_mono_ns"].update(
            loop_end_mono_ns=300, loop_end_reason="unstarted"),
        lambda d: d["evidence"]["scheduling"]["phase_mono_ns"].update(
            loop_end_reason="expiry"),
        lambda d: d["evidence"]["scheduling"].update(sink_policy="drop-all"),
        lambda d: d["evidence"]["scheduling"].update(drain_repolls=-1),
        lambda d: d["evidence"]["scheduling"].update(drain_repolls=True),
        lambda d: d["evidence"]["scheduling"].update(
            terminal_drain_truncated="no"),
        lambda d: d["evidence"]["scheduling"].update(terminal_drain_bound=0),
        lambda d: d["evidence"]["scheduling"]["phase_ms"].pop("detach"),
        lambda d: d["evidence"]["scheduling"]["phase_ms"].update(
            discovery="fast"),
        lambda d: d["evidence"]["scheduling"]["phase_ms"].update(
            discovery_terminal="slow"),
        lambda d: d["evidence"]["scheduling"].update(extra_key=1),
        # Split identities: the shares must sum to the published counters.
        lambda d: d["evidence"]["scheduling"].update(detach_event_loss=5),
        lambda d: d["evidence"]["scheduling"].update(detach_discovery_loss=1),
        lambda d: d["evidence"].update(event_loss=11),
    ):
        bad = copy.deepcopy(scheduled)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_scheduling_evidence(bad["evidence"]))
    print("scheduling evidence is exact and its loss splits are identities: OK")
    # v0.7.2 metrics disclosure: the shared gap, member-stop, rebuild
    # and learned counts ride metrics documents (exact u64, admitted
    # within total, nothing staged), and the scope row files exactly
    # when a non-owned metrics capture loses short-lived processes.
    # The profile lane never carries the row. Each mutant below must
    # fail; together they kill the exact_metrics_gap_counts guards.
    scope_row = {"name": METRICS_SKIP_SUBJECT,
                 "reason": next(iter(METRICS_SKIP_REASONS))}

    def settled_metrics(gaps, rows):
        base = evidence_fixture({})
        base["pid_descendant_gaps"] = gaps
        base["skipped"] = list(rows)
        shaped = document_fixture(
            base, schema=METRICS_SCHEMA, mode="metrics",
            privacy="aggregate-only")
        shaped = settle_fixture_verdict(shaped)
        if gaps:
            shaped["evidence"]["completeness"] = "PARTIAL"
        return shaped

    gapped = settled_metrics(2, [dict(scope_row)])
    exact_metrics_schema(gapped)
    quiet = settled_metrics(0, [])
    exact_metrics_schema(quiet)
    for mutate in (
        lambda d: d["evidence"].update(learned_staged_files=1),
        lambda d: d["evidence"].update(learned_event_loss=1),
        lambda d: d["evidence"].update(learned_cap_skipped=1),
        lambda d: d["evidence"].update(learned_proof_gaps=1),
        lambda d: d["evidence"].update(pid_descendant_gaps_admitted=3),
        lambda d: d["evidence"].update(pid_descendant_gaps_admitted=True),
        lambda d: d["evidence"].update(pid_descendant_gaps="2"),
        lambda d: d["evidence"].update(skipped=[]),
        lambda d: d["evidence"].update(
            skipped=[dict(scope_row), dict(scope_row)]),
        lambda d: d["evidence"].update(skipped=[dict(
            scope_row, reason="wrong reason with target-derived text")]),
        lambda d: d["evidence"].update(skipped=[dict(scope_row, x=1)]),
        lambda d: d["evidence"].update(
            skipped=[{"name": METRICS_SKIP_SUBJECT}]),
        lambda d: d["evidence"].update(skipped=["x"]),
    ):
        bad = copy.deepcopy(gapped)
        mutate(bad)
        settle_fixture_verdict(bad)
        rejected(lambda bad=bad: exact_metrics_schema(bad))
    stray = settled_metrics(0, [dict(scope_row)])
    rejected(lambda: exact_metrics_schema(stray))
    owned = settled_metrics(2, [dict(scope_row)])
    owned["evidence"]["child_still_running"] = False
    owned["evidence"]["run_tree_handed_back"] = 0
    rejected(lambda: exact_metrics_schema(owned, run=True))
    # Owned runs learn from their own tree through policy-independent
    # staging, so nonzero learned counts are valid there (without
    # ever owing the scope row).
    owned_learned = settled_metrics(2, [])
    owned_learned["evidence"].update(
        learned_staged_files=2, learned_event_loss=1,
        learned_cap_skipped=0, learned_proof_gaps=1,
        child_still_running=False, run_tree_handed_back=0)
    owned_learned = settle_fixture_verdict(owned_learned)
    owned_learned["evidence"]["completeness"] = "PARTIAL"
    exact_metrics_schema(owned_learned, run=True)
    profiled = document_fixture(
        evidence_fixture({}), schema=PROFILE_SCHEMA, mode="profile",
        privacy="allowlisted")
    profiled["evidence"]["skipped"] = [dict(scope_row)]
    profiled = settle_fixture_verdict(profiled)
    rejected(lambda: exact_profile_v3_selection(profiled))
    print("metrics gap counts and the scope row file exactly: OK")
    # Shadowed-guard direct batteries (fix5): the product schema
    # mirrors these value rules, so entry-level killers die at the
    # boundary first; direct calls keep the downstream guards killed.
    # Selection vocabularies (schema enums shadow the entries).
    rejected(lambda: exact_selection_request(
        {"name": "bogus", "version": "v3_0", "flags": 0}, "r"))
    rejected(lambda: exact_selection_result(
        {"name": "exact_standard", "version": "v3_0", "flags": "bogus"},
        "r"))
    print("selection request/result vocabularies refuse directly: OK")
    backend = {"selection": "auto", "fallback": None,
               "scope_filter": "perf-task+bpf"}
    scope_doc = document_fixture(
        evidence_fixture({}), schema=PROFILE_SCHEMA, mode="profile",
        privacy="allowlisted")
    rejected(lambda: exact_attach_backend(
        dict(backend, selection="bogus"), None, scope_doc))
    rejected(lambda: exact_attach_backend(
        dict(backend, scope_filter="bogus"), None, scope_doc))
    print("attach backend selection/filter vocabularies refuse directly: OK")
    # Additive closures (schema mirrors shadow the entries).
    rejected(lambda: exact_excluded_modules(
        [{"path": "/x", "dev": 0, "ino": 1, "processes": 0}]))
    print("excluded modules require a positive process count directly: OK")
    rescan_base = document_fixture(
        evidence_fixture({}), schema=PROFILE_SCHEMA, mode="profile",
        privacy="allowlisted")
    rescan = exit_rescan_doc(rescan_base)["evidence"]
    rescan_missing = dict(rescan)
    del rescan_missing["exit_rescan_calls"]
    rejected(lambda: exact_exit_rescans(rescan_missing))
    rescan_long = dict(rescan)
    entries_long = []
    for index in range(17):
        long_entry = copy.deepcopy(rescan["exit_rescan_list"][index % 2])
        long_entry["pid"] = 100 + index
        long_entry["calls"] = None if index == 0 else 1
        entries_long.append(long_entry)
    rescan_long["exit_rescan_list"] = entries_long
    rescan_long["exit_rescan_list_dropped"] = 0
    rescan_long["exit_rescan_processes"] = 17
    rescan_long["exit_rescan_calls"] = None
    rejected(lambda: exact_exit_rescans(rescan_long))
    rescan_pid = copy.deepcopy(rescan)
    rescan_pid["exit_rescan_list"][0]["pid"] = 0
    rejected(lambda: exact_exit_rescans(rescan_pid))
    print("exit-rescan keys/limit/pids refuse directly: OK")
    rejected(lambda: exact_discovery_retry_classes({}))
    rejected(lambda: exact_discovery_retry_classes({"bogus": 1}))
    rejected(lambda: exact_discovery_retry_classes({"process-ended": 0}))
    print("discovery retry classes refuse directly: OK")
    # Lane helpers with schema-mirrored shapes.
    gap_evidence = dict(document_fixture(
        evidence_fixture({}), schema=METRICS_SCHEMA, mode="metrics",
        privacy="aggregate-only")["evidence"])
    gap_evidence.update(pid_descendant_gaps=1,
                        pid_descendant_gaps_admitted=1,
                        completeness="PARTIAL")
    gap_evidence["skipped"] = [
        {"name": METRICS_SKIP_SUBJECT, "reason": "bogus"}]
    rejected(lambda: exact_metrics_gap_counts(gap_evidence))
    print("metrics scope rows stay finite directly: OK")
    verdict_evidence = copy.deepcopy(safe["evidence"])
    verdict_evidence["pid_namespace"] = {
        "observer": "bogus", "kernel_pids": "initial",
        "proc_pids": "observer"}
    # The gap derivation reads the observer (a bogus observer is a
    # recorded pid_namespace cause), so re-settle and go PARTIAL: the
    # refusal below is the observer vocabulary, nothing earlier.
    settle_fixture_verdict({"evidence": verdict_evidence})
    verdict_evidence["completeness"] = "PARTIAL"
    rejected(lambda: exact_terminal_verdict(verdict_evidence))
    print("terminal verdict pid namespace refuses directly: OK")
    fallback_evidence = evidence_fixture(
        {}, sources=("scan", "manifest"))
    scan = fallback_evidence["discovery"][0]
    fallback_evidence["manifest_object_fallbacks"] = [{
        "manifest": 0, "object": 0, "reason": "bogus",
        "replacement": {"dev": list(scan["dev"]), "ino": scan["ino"],
                        "sha256": scan["sha256"]}}]
    fallback_evidence["discovery_uncorroborated"] = 1
    rejected(lambda: exact_manifest_object_fallbacks(fallback_evidence))
    print("manifest fallback reasons refuse directly: OK")
    rejected(lambda: exact_counter_bank_gaps(
        {"failed_slots": 0, "health_failed": False,
         "kernel_failed": False}))
    print("counter bank_gaps omits clean objects directly: OK")
    exact_counter_bank_gaps(
        {"failed_slots": 1, "health_failed": False,
         "kernel_failed": False})
    print("counter bank_gaps accepts a dirty object directly: OK")
    health_gap = {
        "mode": "counts", "generation": 2,
        "read_window": {"started_ns": 10, "finished_ns": 20},
        "status": "fresh",
        "health": {"saturated": False, "contended": False},
        "discontinuity": False, "failure": None,
        "bank_gaps": {"failed_slots": 0, "health_failed": True,
                      "kernel_failed": False},
    }
    rejected(lambda: exact_counter_collection(health_gap))
    print("counter collection reports unknown health on a health gap directly: OK")
    health_gap["health"] = None
    exact_counter_collection(health_gap)
    print("counter collection accepts unknown health on a health gap directly: OK")
    # Boundary-valid lane violations (fix5): documents the product
    # schema accepts but the lane must refuse. The tag, scope and
    # provider-count violations die at the boundary or a rowed sibling
    # (rowed siblings name the overlap), so only the induced-selection call,
    # the induced mode guard and the canary mode guard need batteries.
    mistimed_canary = copy.deepcopy(safe)
    mistimed_canary["capture"]["mode"] = "metrics"
    rejected(lambda: validate_canary(
        "default-safe-profile", mistimed_canary))
    print("canary requires its lane capture mode: OK")
    g1 = evidence_fixture(G1_SURFACES, sources=("scan", "manifest"))
    g1_path = g1["discovery"][0]["path"]
    for surface, source in zip(g1["surfaces"], [
        "legacy_function_list",
        f"{g1_path} table 2.40",
        "interface[0] exact_standard",
        f"{g1_path} table 3.0",
        "interface[2] exact_standard",
    ]):
        surface["source"] = source
    g1.update(
        table_entries=161, slots=93, attached_probes=186,
        vendor_interfaces=1, interface_list="ok",
        aliased=[["C_CancelFunction", "C_WaitForSlotEvent"]],
        skipped=[{"name": "C_GetFunctionStatus",
                  "reason": "null pointer"}] * 2,
    )
    induced_doc = document_fixture(g1)
    crowded_g1 = copy.deepcopy(induced_doc)
    crowded_g1["evidence"]["interface_selection"]["providers"] = [
        {"module": 0, "coverage": "observed"},
        {"module": 0, "coverage": "observed"},
    ]
    rejected(lambda: validate_induced("G1", crowded_g1))
    print("induced runs profile selection on its document: OK")
    mistimed = copy.deepcopy(induced_doc)
    mistimed["capture"]["mode"] = "metrics"
    rejected(lambda: validate_induced("G1", mistimed))
    print("induced requires profile capture mode: OK")
    # Product-schema boundary batteries (fix5): every form accepts its
    # valid documents and refuses its violations; neutering the boundary
    # dies here (the wiring proof).
    _boundary_self_test()
    print("product-schema boundary accepts its forms, refuses its violations: OK")
    print("self-test: OK")


def main(argv=None):
    # Guard-compatible entry: argv defaults from the real command line so the
    # module entry point stays exactly `raise SystemExit(guarded_main(main))`.
    # No diagnostic channel: every failure collapses through the guard, and
    # only the CI boundary wrapper may publish a summary of a failed step.
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv == ["--self-test"]:
        self_test()
        return
    require(len(argv) >= 1, "usage: check-capture-evidence.py MODE ...")
    if argv[0] == "lane13-knative-metrics" and len(argv) == 3:
        validate_lane13_knative_metrics(
            load_json(argv[1]),
            expected_counts(argv[2]),
        )
    elif argv[0] == "lane02-owned-run-metrics" and len(argv) == 4:
        validate_lane02_owned_run_metrics(
            load_json(argv[1]),
            expected_counts(argv[2]),
            argv[3],
        )
    elif argv[0] == "shared-layer-metrics" and len(argv) in (3, 4, 5):
        multiplier = int(argv[3]) if len(argv) >= 4 else 1
        uncertainties = int(argv[4]) if len(argv) == 5 else 1
        validate_shared_layer_metrics(
            load_json(argv[1]),
            expected_counts(argv[2]),
            multiplier,
            uncertainties,
        )
    elif argv[0].startswith("clean-metrics") and len(argv) in (3, 4):
        discovery = argv[0][len("clean-metrics") :].lstrip("-") or "scan"
        multiplier = int(argv[3]) if len(argv) == 4 else 1
        validate_clean_metrics(
            load_json(argv[1]),
            expected_counts(argv[2]),
            multiplier,
            discovery=discovery,
        )
    elif argv[0] == "canary" and len(argv) in (3, 4):
        trace = argv[1].endswith("-trace")
        target_bits = 64 if len(argv) == 3 else int(argv[3])
        validate_canary(argv[1], load_canary(argv[2], trace), target_bits)
    elif argv[0] == "induced" and len(argv) == 3:
        validate_induced(argv[1], load_json(argv[2]))
    else:
        raise AssertionError(
            "usage: check-capture-evidence.py "
            "clean-metrics[-corroborated|-manifest-only] OUTPUT EXPECTED [MULTIPLIER] | "
            "shared-layer-metrics OUTPUT EXPECTED [MULTIPLIER [UNCERTAINTIES]] | "
            "lane13-knative-metrics OUTPUT EXPECTED | "
            "lane02-owned-run-metrics OUTPUT EXPECTED POLICY | "
            "canary LANE OUTPUT [32|64] | induced G[1-5] OUTPUT | --self-test"
        )


if __name__ == "__main__":
    raise SystemExit(guarded_main(main))
