#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Assemble the system-scope matrix and render its public upload copy.

The gated cells write one full `record.json` per condition: observer
argv, module paths, stderr-derived refusal reasons, match notes,
artifact paths. That detail stays runner-local: `matrix.json` embeds
the full records for the local validator, and only `public-matrix.json`
is uploaded. The public copy is a strict allowlist projection: fixed
enums, booleans, integer counters, finite numbers and digests, with
enumerated keys at every level. Free text is never copied; refusal
reasons map to a fixed code table (`unknown` by default).

Anything unexpected fails closed: a foreign record schema, a missing
required key, a mistyped counter, or a public document that does not
validate against the schema below refuses the whole render with a
nonzero exit instead of publishing a partial matrix.
"""
import argparse
import importlib.util
import json
import math
import re
import sys
from pathlib import Path

LOCAL_MATRIX_SCHEMA = "p11scope/system-scope-matrix/v1"
PUBLIC_MATRIX_SCHEMA = "p11scope/system-scope-public-matrix/v1"
PUBLIC_RECORD_SCHEMA = "p11scope/system-scope-public-record/v1"
RECORD_SCHEMA = "p11scope/system-scope-measurement/v1"

_SHA_RE = re.compile(r"[0-9a-f]{40}")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_GATE_PLATEAU_RE = re.compile(r"marker\+plateau\(fds=\d+\)\+settle:20s")

SCOPES = frozenset({"pid", "system"})
MODES = frozenset({"metrics", "profile", "trace"})
SINKS = frozenset({"file", "discard", "slow-pipe"})
MAPPING_GATES = frozenset({"pre-observer", "post-attach"})
DETAILED_PROFILES = frozenset({"default", "wide-detailed-2112"})
HARNESS_NAME = "system-scope-measure.sh"

VERDICT_CODES = {"COMPLETE": "COMPLETE", "PARTIAL": "PARTIAL",
                 "unknown": "unknown"}
REPORT_SCHEMA_CODES = {
    "p11scope/observed-profile/v3": "observed-profile-v3",
    "p11scope/observed-profile/v3-metrics": "observed-profile-v3-metrics",
    "trace-stream": "trace-stream",
}
COUNTERS_SOURCE_CODES = {"check-capture-evidence.py:COUNTERS": "oracle",
                         "embedded-fallback": "embedded-fallback"}
OBSERVED_SOURCE_CODES = {
    "trace lines (delivered: lossy, ring-dependent)": "trace-lines",
    "aggregate maps (ring-independent kernel counts)": "aggregate-maps",
}
BUILD_PROFILE_CODES = frozenset({"release", "debug", "explicit-binary"})
GATE_CODES = frozenset({"frame", "marker-settle", "marker-plateau-settle"})
ATTACH_SOURCE_CODES = frozenset({"frame_gate_release_latest_bound",
                                 "fd_95pct_estimate",
                                 "observer_authoritative"})
CAPTURE_SOURCE_CODES = frozenset({"external_bounds",
                                  "fd_estimate_plus_duration",
                                  "observer_authoritative"})
LOOP_END_SOURCE_CODES = frozenset({"observer_authoritative",
                                   "external_markers_or_expiry"})
LOOP_END_REASON_CODES = frozenset({"expiry", "cancel", "target-exit",
                                   "limit", "error", "unknown-early-exit"})
BURST_RELATION_CODES = frozenset({"inside", "outside", "unknown",
                                  "unchecked"})
ATTRIBUTION_CODES = frozenset({"lossless", "lossless-unverified",
                               "UNATTRIBUTED", "guarded", "attributed"})
GATE_STRENGTH_CODES = frozenset({"strong", "weak"})

# Whole-refusal reason families, first match wins on the lowercased
# reason. Grounded in the observer vocabulary: "module needs N more;"
# (plan.rs whole_refusal_needed_count), "slot N dropped/lost ..."
# (engine.rs slot_binding_loss_skip), the fd-budget UNREADABLE_REASON.
# Anything else — including planted secrets — maps to "unknown".
REFUSAL_PATTERNS = (
    ("module needs ", "capacity"),
    ("capacity", "capacity"),
    ("attach slot", "capacity"),
    ("slot ", "attach-slot"),
    ("could not be read", "unreadable"),
    ("unreadable", "unreadable"),
)
REFUSAL_CODES = frozenset({"capacity", "attach-slot", "unreadable",
                           "unknown"})


class PublicRenderError(Exception):
    """A record, identity file or CLI input the public renderer refuses."""


def _refuse(path, expectation):
    raise PublicRenderError(f"{path}: want {expectation}")


def _require_int(value, path):
    if type(value) is not int:
        _refuse(path, "int")
    return value


def _optional_int(value, path):
    if value is None:
        return None
    return _require_int(value, path)


def _require_bool(value, path):
    if type(value) is not bool:
        _refuse(path, "bool")
    return value


def _optional_bool(value, path):
    if value is None:
        return None
    return _require_bool(value, path)


def _optional_number(value, path):
    """A finite JSON number, or None when the producer left it blank."""
    if value is None:
        return None
    if type(value) is bool or not isinstance(value, (int, float)):
        _refuse(path, "finite number or null")
    if not math.isfinite(value):
        _refuse(path, "finite number or null")
    return value


def _optional_float(value, path):
    if value is None:
        return None
    if type(value) is not float or not math.isfinite(value):
        _refuse(path, "finite float or null")
    return value


def _require_enum(value, allowed, path):
    # Exact type-and-value match: True must not validate as 1, and 1
    # must not validate as True.
    for member in allowed:
        if type(value) is type(member) and value == member:
            return value
    _refuse(path, "one of " + ",".join(
        sorted(str(member) for member in allowed)))


def _map_code(value, table, path):
    """Map producer text to a fixed code; anything unrecognized is unknown.

    Total on purpose: unexpected bytes — including a planted secret —
    must degrade to the "unknown" code, never break the lane or leak.
    """
    if isinstance(table, dict):
        return table.get(value, "unknown")
    return value if value in table else "unknown"


def _require_sha(value, path):
    if type(value) is not str or _SHA_RE.fullmatch(value) is None:
        _refuse(path, "40 lowercase hex")
    return value


def _require_digest(value, path):
    if type(value) is not str or _DIGEST_RE.fullmatch(value) is None:
        _refuse(path, "64 lowercase hex")
    return value


def _require_list(value, path):
    if not isinstance(value, list):
        _refuse(path, "list")
    return value


def _require_dict(value, path):
    if not isinstance(value, dict):
        _refuse(path, "object")
    return value


def classify_refusal_reason(reason):
    """Map a stderr-derived refusal reason to a fixed code (unknown-safe)."""
    if not isinstance(reason, str):
        return "unknown"
    lowered = reason.lower()
    for needle, code in REFUSAL_PATTERNS:
        if needle in lowered:
            return code
    return "unknown"


def classify_gate(value):
    """Map the harness gate string to a fixed code (unknown-safe).

    The plateau gate interpolates its fd count
    ("marker+plateau(fds=N)+settle:20s"); the count is harness config,
    not evidence, so all plateaus share one code.
    """
    if value == "frame":
        return "frame"
    if value == "marker+settle:10s":
        return "marker-settle"
    if isinstance(value, str) and _GATE_PLATEAU_RE.fullmatch(value):
        return "marker-plateau-settle"
    return "unknown"


def parse_ring_bytes(value, path):
    """Requested ring bytes: "default"/None is null, n[K|M] resolves."""
    if value is None or value == "default":
        return None
    if type(value) is int:
        return value
    text = str(value).strip() if isinstance(value, str) else ""
    multiplier = 1
    if text[-1:] in ("K", "M"):
        multiplier = 1024 if text[-1:] == "K" else 1024 * 1024
        text = text[:-1]
    if text.isascii() and text.isdigit():
        return int(text) * multiplier
    _refuse(path, '"default", int, or n[K|M]')


def parse_drain_ms(value, path):
    """Requested drain interval: "default"/None is null, else an int."""
    if value is None or value == "default":
        return None
    if type(value) is int:
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    _refuse(path, '"default" or int')


def _sum_int_map(mapping, path):
    values = _require_dict(mapping, path)
    total = 0
    for name, count in values.items():
        if type(count) is not int:
            _refuse(f"{path}.{name}", "int")
        total += count
    return total


def render_condition(condition, path):
    condition = _require_dict(condition, path)
    try:
        manifest = condition["manifest"]
    except KeyError:
        _refuse(path, "required key 'manifest'")
    detailed = condition.get("detailed_profile")
    if detailed is not None:
        _require_enum(detailed, DETAILED_PROFILES, path + ".detailed_profile")
    return {
        "scope": _require_enum(condition.get("scope"), SCOPES,
                               path + ".scope"),
        "mode": _require_enum(condition.get("mode"), MODES, path + ".mode"),
        "duration_s": _require_int(condition.get("duration_s"),
                                   path + ".duration_s"),
        "n_calls": _require_int(condition.get("n_calls"), path + ".n_calls"),
        "pace_us": _require_int(condition.get("pace_us"), path + ".pace_us"),
        "seed": _require_int(condition.get("seed"), path + ".seed"),
        "map_early": _require_enum(condition.get("map_early"), (0, 1),
                                   path + ".map_early"),
        "ring_bytes": parse_ring_bytes(condition.get("ring_bytes"),
                                       path + ".ring_bytes"),
        "drain_interval_ms": parse_drain_ms(
            condition.get("drain_interval_ms"), path + ".drain_interval_ms"),
        "sink": _require_enum(condition.get("sink"), SINKS, path + ".sink"),
        "sink_rate_kbps": _require_int(condition.get("sink_rate_kbps"),
                                       path + ".sink_rate_kbps"),
        "gate": classify_gate(condition.get("gate")),
        "mapping_gate": _require_enum(condition.get("mapping_gate"),
                                      MAPPING_GATES, path + ".mapping_gate"),
        "has_manifest": True if isinstance(manifest, str) else (
            False if manifest is None else _refuse(
                path + ".manifest", "path string or null")),
        "build_profile": _map_code(condition.get("build_profile"),
                                   BUILD_PROFILE_CODES, path),
        "detailed_profile": detailed,
    }


def render_host(host, path):
    host = _require_dict(host, path)
    return {
        "ncpu": _require_int(host.get("ncpu"), path + ".ncpu"),
        "possible_cpus": _require_int(host.get("possible_cpus"),
                                      path + ".possible_cpus"),
        "loadavg_1m": _optional_float(host.get("loadavg_1m"),
                                      path + ".loadavg_1m"),
        "loadavg_5m": _optional_float(host.get("loadavg_5m"),
                                      path + ".loadavg_5m"),
        "loadavg_15m": _optional_float(host.get("loadavg_15m"),
                                       path + ".loadavg_15m"),
    }


def render_harness(harness, matrix_rev, path):
    harness = _require_dict(harness, path)
    name = harness.get("name")
    if name != HARNESS_NAME:
        _refuse(path + ".name", HARNESS_NAME)
    git_rev = _require_sha(harness.get("git_rev"), path + ".git_rev")
    if git_rev != matrix_rev:
        _refuse(path + ".git_rev", "the matrix revision (mixed-rev matrix)")
    return {
        "name": HARNESS_NAME,
        "git_rev": git_rev,
        "git_clean": _require_bool(harness.get("git_clean"),
                                   path + ".git_clean"),
        "git_tracked_clean": _require_bool(
            harness.get("git_tracked_clean"), path + ".git_tracked_clean"),
        "observer_exit": _require_int(harness.get("observer_exit"),
                                      path + ".observer_exit"),
        "observer_timed_out": _require_bool(
            harness.get("observer_timed_out"), path + ".observer_timed_out"),
        "observer_signal": _optional_int(harness.get("observer_signal"),
                                         path + ".observer_signal"),
    }


def render_capture_block(block, path):
    block = _require_dict(block, path)
    return {
        "scope": _map_code(block.get("scope"), SCOPES, path),
        "mode": _map_code(block.get("mode"), MODES, path),
        "ring_bytes": _optional_int(block.get("ring_bytes"),
                                    path + ".ring_bytes"),
        "drain_interval_ms": _optional_int(block.get("drain_interval_ms"),
                                           path + ".drain_interval_ms"),
    }


def _optional_label(value, codes):
    if value is None:
        return None
    return value if value in codes else "unknown"


def render_phases(phases, path):
    phases = _require_dict(phases, path)
    warnings = phases.get("method_warnings")
    if not isinstance(warnings, list):
        _refuse(path + ".method_warnings", "list")
    for key in ("loop_end_reason", "loop_end_source", "burst_window_relation",
                "burst_outside_window"):
        if key not in phases:
            _refuse(path, f"required key '{key}'")
    return {
        "discovery_s": _optional_number(phases.get("discovery_s"),
                                        path + ".discovery_s"),
        "load_s": _optional_number(phases.get("load_s"), path + ".load_s"),
        "attach_s": _optional_number(phases.get("attach_s"),
                                     path + ".attach_s"),
        "capture_measured_s": _optional_number(
            phases.get("capture_measured_s"), path + ".capture_measured_s"),
        "capture_requested_s": _optional_number(
            phases.get("capture_requested_s"), path + ".capture_requested_s"),
        "drain_s": _optional_number(phases.get("drain_s"), path + ".drain_s"),
        "detach_s": _optional_number(phases.get("detach_s"),
                                     path + ".detach_s"),
        "publish_s": _optional_number(phases.get("publish_s"),
                                      path + ".publish_s"),
        "wall_s": _optional_number(phases.get("wall_s"), path + ".wall_s"),
        "attach_fd_estimate_s": _optional_number(
            phases.get("attach_fd_estimate_s"),
            path + ".attach_fd_estimate_s"),
        "capture_proven_lower_bound_s": _optional_number(
            phases.get("capture_proven_lower_bound_s"),
            path + ".capture_proven_lower_bound_s"),
        "fd_baseline": _optional_int(phases.get("fd_baseline"),
                                     path + ".fd_baseline"),
        "fd_max": _optional_int(phases.get("fd_max"), path + ".fd_max"),
        "burst_outside_window": _optional_bool(
            phases.get("burst_outside_window"),
            path + ".burst_outside_window"),
        "burst_window_relation": _map_code(
            phases.get("burst_window_relation"), BURST_RELATION_CODES, path),
        "attach_boundary_source": _optional_label(
            phases.get("attach_boundary_source"), ATTACH_SOURCE_CODES),
        "capture_boundary_source": _optional_label(
            phases.get("capture_boundary_source"), CAPTURE_SOURCE_CODES),
        "loop_end_source": _optional_label(phases.get("loop_end_source"),
                                           LOOP_END_SOURCE_CODES),
        "loop_end_reason": _map_code(phases.get("loop_end_reason"),
                                     LOOP_END_REASON_CODES, path),
        "method_warning_count": len(warnings),
    }


def render_window(window, path):
    window = _require_dict(window, path)
    return {
        "gate_strength": _require_enum(window.get("gate_strength"),
                                       GATE_STRENGTH_CODES,
                                       path + ".gate_strength"),
        "window_valid": _require_bool(window.get("window_valid"),
                                      path + ".window_valid"),
    }


def render_event_path(event_path, path):
    event_path = _require_dict(event_path, path)
    return {
        "generated_total": _optional_int(event_path.get("generated_total"),
                                         path + ".generated_total"),
        "kernel_observed_total": _optional_int(
            event_path.get("kernel_observed_total"),
            path + ".kernel_observed_total"),
        "kernel_loss_event": _optional_int(
            event_path.get("kernel_loss_event"), path + ".kernel_loss_event"),
        "ring_capacity_records": _optional_int(
            event_path.get("ring_capacity_records"),
            path + ".ring_capacity_records"),
        "predicted_burst_loss": _optional_int(
            event_path.get("predicted_burst_loss"),
            path + ".predicted_burst_loss"),
        "burst_wall_s": _optional_number(event_path.get("burst_wall_s"),
                                         path + ".burst_wall_s"),
        "burst_rate_per_s": _optional_number(
            event_path.get("burst_rate_per_s"), path + ".burst_rate_per_s"),
        "delivered_derived": _optional_int(
            event_path.get("delivered_derived"),
            path + ".delivered_derived"),
        "lines_vs_raw_calls_match": _optional_bool(
            event_path.get("lines_vs_raw_calls_match"),
            path + ".lines_vs_raw_calls_match"),
    }


def render_scheduling(scheduling, path):
    scheduling = _require_dict(scheduling, path)
    check = _require_dict(scheduling.get("check"), path + ".check")
    attribution = _require_dict(scheduling.get("attribution"),
                                path + ".attribution")
    return {
        "check_ok": _require_bool(check.get("ok"), path + ".check.ok"),
        "attribution_status": _map_code(attribution.get("status"),
                                        ATTRIBUTION_CODES, path),
    }


def render_cancel_probe(probe, path):
    if probe is None:
        return None
    probe = _require_dict(probe, path)
    verdict = _require_dict(probe.get("verdict"), path + ".verdict")
    marker = probe.get("marker")
    if marker is not None:
        marker = _require_dict(marker, path + ".marker")
    return {
        "pass": _require_bool(verdict.get("pass"), path + ".verdict.pass"),
        "marker_signal": _optional_int(
            None if marker is None else marker.get("signal"),
            path + ".marker.signal"),
        "marker_ticks": _optional_int(
            None if marker is None else marker.get("ticks"),
            path + ".marker.ticks"),
    }


def render_evidence(evidence, allowed_counters, path):
    evidence = _require_dict(evidence, path)
    counters = _require_dict(evidence.get("counters"), path + ".counters")
    for name, value in counters.items():
        if name not in allowed_counters:
            _refuse(path + ".counters", "known counter names only")
        if value is not None and type(value) is not int:
            _refuse(f"{path}.counters.{name}", "int or null")
    admitted = _require_list(evidence.get("admitted_modules"),
                             path + ".admitted_modules")
    admitted_tables = 0
    for index, module in enumerate(admitted):
        module = _require_dict(module, f"{path}.admitted_modules[{index}]")
        tables = module.get("tables")
        if type(tables) is not int:
            _refuse(f"{path}.admitted_modules[{index}].tables",
                    "int table count")
        admitted_tables += tables
    refused = _require_list(evidence.get("refused_modules"),
                            path + ".refused_modules")
    reasons = []
    for index, module in enumerate(refused):
        module = _require_dict(module, f"{path}.refused_modules[{index}]")
        reasons.append(classify_refusal_reason(module.get("reason")))
    mechanisms = evidence.get("attach_mechanisms")
    if mechanisms is not None and not isinstance(mechanisms, list):
        _refuse(path + ".attach_mechanisms", "list or null")
    return {
        "scan_ms": _optional_int(evidence.get("scan_ms"),
                                 path + ".scan_ms"),
        "counters_source": _map_code(evidence.get("counters_source"),
                                     COUNTERS_SOURCE_CODES, path),
        "counters": dict(counters),
        "attach_failure_count": len(_require_list(
            evidence.get("attach_failures"), path + ".attach_failures")),
        "attached_probes": _require_int(evidence.get("attached_probes"),
                                        path + ".attached_probes"),
        "slots_allocated": _require_int(evidence.get("slots_allocated"),
                                        path + ".slots_allocated"),
        "slots_active_derived": _require_int(
            evidence.get("slots_active_derived"),
            path + ".slots_active_derived"),
        "table_entries": _optional_int(evidence.get("table_entries"),
                                       path + ".table_entries"),
        "admitted_module_count": len(admitted),
        "admitted_tables_total": admitted_tables,
        "refused_module_count": len(refused),
        "refused_reasons": reasons,
        "modules_skipped_count": len(_require_list(
            evidence.get("modules_skipped"), path + ".modules_skipped")),
        "tables_admitted": _require_int(evidence.get("tables_admitted"),
                                        path + ".tables_admitted"),
        "tables_refused": _require_int(evidence.get("tables_refused"),
                                       path + ".tables_refused"),
        "surfaces_total": _require_int(evidence.get("surfaces_total"),
                                       path + ".surfaces_total"),
        "spill_uncorroborated_candidates": _optional_int(
            evidence.get("spill_uncorroborated_candidates"),
            path + ".spill_uncorroborated_candidates"),
        "in_flight_at_end": _optional_int(evidence.get("in_flight_at_end"),
                                          path + ".in_flight_at_end"),
        "attach_mechanism_count": (None if mechanisms is None
                                   else len(mechanisms)),
    }


def render_truth_vs_observed(truth_vs_observed, path):
    truth_vs_observed = _require_dict(truth_vs_observed, path)
    owned = truth_vs_observed.get("owned_observed")
    if owned is not None:
        owned_total = _sum_int_map(owned, path + ".owned_observed")
    else:
        owned_total = None
    return {
        "truth_total": _sum_int_map(truth_vs_observed.get("truth"),
                                    path + ".truth"),
        "truth_prego_total": _sum_int_map(
            truth_vs_observed.get("truth_prego"), path + ".truth_prego"),
        "observed_total": _sum_int_map(truth_vs_observed.get("observed"),
                                       path + ".observed"),
        "observed_source": _map_code(
            truth_vs_observed.get("observed_source"),
            OBSERVED_SOURCE_CODES, path),
        "kernel_observed_total": _optional_int(
            truth_vs_observed.get("kernel_observed_total"),
            path + ".kernel_observed_total"),
        "owned_observed_total": owned_total,
        "counts_match": _require_bool(truth_vs_observed.get("counts_match"),
                                      path + ".counts_match"),
    }


_OBSERVER_METRICS = ("sample_wall_s", "cpu_user_s", "cpu_sys_s",
                     "cpu_total_s", "cpu_pct_of_wall", "rss_max_bytes",
                     "rss_first_bytes", "rss_last_bytes", "fds_max",
                     "threads_max")


def render_observer(observer, path):
    observer = _require_dict(observer, path)
    public = {"samples": _require_int(observer.get("samples"),
                                      path + ".samples")}
    for key in _OBSERVER_METRICS:
        public[key] = _optional_number(observer.get(key), path + "." + key)
    return public


def render_trace_stream(stream, path):
    if stream is None:
        return None
    stream = _require_dict(stream, path)
    count_evidence = _require_dict(stream.get("count_evidence"),
                                   path + ".count_evidence")
    return {
        "call_lines_total": _require_int(stream.get("call_lines_total"),
                                         path + ".call_lines_total"),
        "qualified_lines": _require_int(stream.get("qualified_lines"),
                                        path + ".qualified_lines"),
        "mechanism_lines": _require_int(stream.get("mechanism_lines"),
                                        path + ".mechanism_lines"),
        "lost_total": _require_int(stream.get("lost_total"),
                                   path + ".lost_total"),
        "truncated": _require_bool(stream.get("truncated"),
                                   path + ".truncated"),
        "count_evidence": {
            "stats_entered": _optional_int(
                count_evidence.get("stats_entered"),
                path + ".count_evidence.stats_entered"),
            "stats_returned": _optional_int(
                count_evidence.get("stats_returned"),
                path + ".count_evidence.stats_returned"),
            "raw_calls": _optional_int(
                count_evidence.get("raw_calls"),
                path + ".count_evidence.raw_calls"),
        },
        "crosscheck_holds": _require_bool(stream.get("crosscheck_holds"),
                                          path + ".crosscheck_holds"),
    }


def render_detailed_resources(detailed, path):
    if detailed is None:
        return None
    detailed = _require_dict(detailed, path)
    inputs = _require_dict(detailed.get("inputs"), path + ".inputs")
    resources = _require_dict(detailed.get("resources"), path + ".resources")
    return {
        "profile": _require_enum(detailed.get("profile"),
                                 DETAILED_PROFILES, path + ".profile"),
        "possible_cpus": _require_int(inputs.get("possible_cpus"),
                                      path + ".inputs.possible_cpus"),
        "component_payload_bytes": _require_int(
            resources.get("component_payload_bytes"),
            path + ".resources.component_payload_bytes"),
        "static_singles_links": _require_int(
            resources.get("static_singles_links"),
            path + ".resources.static_singles_links"),
    }


def render_public_record(record, matrix_rev, allowed_counters, path="record"):
    """Project one full measurement record onto the public schema."""
    record = _require_dict(record, path)
    if record.get("schema") != RECORD_SCHEMA:
        _refuse(path + ".schema", RECORD_SCHEMA)
    for key in ("condition", "host", "harness", "verdict", "report_schema",
                "capture_block", "phases", "window", "event_path",
                "scheduling", "cancel_probe", "evidence",
                "truth_vs_observed", "observer", "trace_stream"):
        if key not in record:
            _refuse(path, f"required key '{key}'")
    return {
        "schema": PUBLIC_RECORD_SCHEMA,
        "condition": render_condition(record["condition"],
                                      path + ".condition"),
        "host": render_host(record["host"], path + ".host"),
        "harness": render_harness(record["harness"], matrix_rev,
                                  path + ".harness"),
        "verdict": _map_code(record["verdict"], VERDICT_CODES, path),
        "report_schema": _map_code(record["report_schema"],
                                   REPORT_SCHEMA_CODES, path),
        "capture_block": render_capture_block(record["capture_block"],
                                              path + ".capture_block"),
        "phases": render_phases(record["phases"], path + ".phases"),
        "window": render_window(record["window"], path + ".window"),
        "event_path": render_event_path(record["event_path"],
                                        path + ".event_path"),
        "scheduling": render_scheduling(record["scheduling"],
                                        path + ".scheduling"),
        "cancel_probe": render_cancel_probe(record["cancel_probe"],
                                            path + ".cancel_probe"),
        "evidence": render_evidence(record["evidence"], allowed_counters,
                                    path + ".evidence"),
        "truth_vs_observed": render_truth_vs_observed(
            record["truth_vs_observed"], path + ".truth_vs_observed"),
        "observer": render_observer(record["observer"],
                                    path + ".observer"),
        "trace_stream": render_trace_stream(record["trace_stream"],
                                            path + ".trace_stream"),
        "detailed_resources": render_detailed_resources(
            record.get("detailed_resources"), path + ".detailed_resources"),
    }


# Output schema: every public string is an enumerated code, a git sha
# or a digest; no free text can validate. ("?" suffix allows null.)
_INT = "int"
_INT_OR_NULL = "int?"
_BOOL = "bool"
_NUMBER_OR_NULL = "number?"
_FLOAT_OR_NULL = "float?"


def _check_scalar(spec, value, allowed_counters, path):
    if spec == _INT:
        _require_int(value, path)
    elif spec == _INT_OR_NULL:
        _optional_int(value, path)
    elif spec == _BOOL:
        _require_bool(value, path)
    elif spec == _NUMBER_OR_NULL:
        _optional_number(value, path)
    elif spec == _FLOAT_OR_NULL:
        _optional_float(value, path)
    elif spec == "counters":
        counters = _require_dict(value, path)
        for name, count in counters.items():
            if name not in allowed_counters:
                _refuse(path, "known counter names only")
            if count is not None and type(count) is not int:
                _refuse(f"{path}.{name}", "int or null")
    elif spec == "reasons":
        reasons = _require_list(value, path)
        for reason in reasons:
            _require_enum(reason, REFUSAL_CODES, path)
    elif isinstance(spec, tuple) and spec[0] == "const":
        if value != spec[1]:
            _refuse(path, repr(spec[1]))
    elif isinstance(spec, tuple) and spec[0] == "enum":
        _require_enum(value, spec[1], path)
    elif isinstance(spec, tuple) and spec[0] == "enum?":
        if value is not None:
            _require_enum(value, spec[1], path)
    elif spec == "sha":
        _require_sha(value, path)
    elif spec == "digest":
        if not isinstance(value, str) or not value.startswith("sha256:"):
            _refuse(path, "'sha256:' + 64 hex")
        _require_digest(value[len("sha256:"):], path)
    elif isinstance(spec, tuple) and spec[0] == "maybe":
        if value is not None:
            _check_object(spec[1], value, allowed_counters, path)
    elif isinstance(spec, dict):
        _check_object(spec, value, allowed_counters, path)
    else:  # pragma: no cover - the schema below is static
        raise AssertionError(f"bad schema spec at {path}: {spec!r}")


def _check_object(schema, value, allowed_counters, path):
    value = _require_dict(value, path)
    if set(value) != set(schema):
        _refuse(path, "exactly the schema keys")
    for key, spec in schema.items():
        _check_scalar(spec, value[key], allowed_counters, path + "." + key)


def _public_condition_schema():
    return {
        "scope": ("enum", SCOPES),
        "mode": ("enum", MODES),
        "duration_s": _INT,
        "n_calls": _INT,
        "pace_us": _INT,
        "seed": _INT,
        "map_early": ("enum", frozenset({0, 1})),
        "ring_bytes": _INT_OR_NULL,
        "drain_interval_ms": _INT_OR_NULL,
        "sink": ("enum", SINKS),
        "sink_rate_kbps": _INT,
        "gate": ("enum", GATE_CODES | {"unknown"}),
        "mapping_gate": ("enum", MAPPING_GATES),
        "has_manifest": _BOOL,
        "build_profile": ("enum", BUILD_PROFILE_CODES | {"unknown"}),
        "detailed_profile": ("enum?", DETAILED_PROFILES),
    }


def _public_record_schema():
    numbers = ("discovery_s", "load_s", "attach_s", "capture_measured_s",
               "capture_requested_s", "drain_s", "detach_s", "publish_s",
               "wall_s", "attach_fd_estimate_s",
               "capture_proven_lower_bound_s")
    phases = {key: _NUMBER_OR_NULL for key in numbers}
    phases.update({
        "fd_baseline": _INT_OR_NULL,
        "fd_max": _INT_OR_NULL,
        "burst_outside_window": ("enum?", frozenset({True, False})),
        "burst_window_relation": ("enum", BURST_RELATION_CODES),
        "attach_boundary_source": ("enum?", ATTACH_SOURCE_CODES | {"unknown"}),
        "capture_boundary_source": ("enum?", CAPTURE_SOURCE_CODES | {"unknown"}),
        "loop_end_source": ("enum?", LOOP_END_SOURCE_CODES | {"unknown"}),
        "loop_end_reason": ("enum", LOOP_END_REASON_CODES | {"unknown"}),
        "method_warning_count": _INT,
    })
    observer = {"samples": _INT}
    observer.update(dict.fromkeys(_OBSERVER_METRICS, _NUMBER_OR_NULL))
    return {
        "schema": ("const", PUBLIC_RECORD_SCHEMA),
        "condition": _public_condition_schema(),
        "host": {
            "ncpu": _INT,
            "possible_cpus": _INT,
            "loadavg_1m": _FLOAT_OR_NULL,
            "loadavg_5m": _FLOAT_OR_NULL,
            "loadavg_15m": _FLOAT_OR_NULL,
        },
        "harness": {
            "name": ("const", HARNESS_NAME),
            "git_rev": "sha",
            "git_clean": _BOOL,
            "git_tracked_clean": _BOOL,
            "observer_exit": _INT,
            "observer_timed_out": _BOOL,
            "observer_signal": _INT_OR_NULL,
        },
        "verdict": ("enum", frozenset(VERDICT_CODES.values())),
        "report_schema": ("enum", frozenset(REPORT_SCHEMA_CODES.values())
                          | {"unknown"}),
        "capture_block": {
            "scope": ("enum", SCOPES | {"unknown"}),
            "mode": ("enum", MODES | {"unknown"}),
            "ring_bytes": _INT_OR_NULL,
            "drain_interval_ms": _INT_OR_NULL,
        },
        "phases": phases,
        "window": {
            "gate_strength": ("enum", GATE_STRENGTH_CODES),
            "window_valid": _BOOL,
        },
        "event_path": {
            "generated_total": _INT_OR_NULL,
            "kernel_observed_total": _INT_OR_NULL,
            "kernel_loss_event": _INT_OR_NULL,
            "ring_capacity_records": _INT_OR_NULL,
            "predicted_burst_loss": _INT_OR_NULL,
            "burst_wall_s": _NUMBER_OR_NULL,
            "burst_rate_per_s": _NUMBER_OR_NULL,
            "delivered_derived": _INT_OR_NULL,
            "lines_vs_raw_calls_match": ("enum?", frozenset({True, False})),
        },
        "scheduling": {
            "check_ok": _BOOL,
            "attribution_status": ("enum", ATTRIBUTION_CODES | {"unknown"}),
        },
        "cancel_probe": ("maybe", {
            "pass": _BOOL,
            "marker_signal": _INT_OR_NULL,
            "marker_ticks": _INT_OR_NULL,
        }),
        "evidence": {
            "scan_ms": _INT_OR_NULL,
            "counters_source": ("enum", frozenset(
                COUNTERS_SOURCE_CODES.values()) | {"unknown"}),
            "counters": "counters",
            "attach_failure_count": _INT,
            "attached_probes": _INT,
            "slots_allocated": _INT,
            "slots_active_derived": _INT,
            "table_entries": _INT_OR_NULL,
            "admitted_module_count": _INT,
            "admitted_tables_total": _INT,
            "refused_module_count": _INT,
            "refused_reasons": "reasons",
            "modules_skipped_count": _INT,
            "tables_admitted": _INT,
            "tables_refused": _INT,
            "surfaces_total": _INT,
            "spill_uncorroborated_candidates": _INT_OR_NULL,
            "in_flight_at_end": _INT_OR_NULL,
            "attach_mechanism_count": _INT_OR_NULL,
        },
        "truth_vs_observed": {
            "truth_total": _INT,
            "truth_prego_total": _INT,
            "observed_total": _INT,
            "observed_source": ("enum", frozenset(
                OBSERVED_SOURCE_CODES.values()) | {"unknown"}),
            "kernel_observed_total": _INT_OR_NULL,
            "owned_observed_total": _INT_OR_NULL,
            "counts_match": _BOOL,
        },
        "observer": observer,
        "trace_stream": ("maybe", {
            "call_lines_total": _INT,
            "qualified_lines": _INT,
            "mechanism_lines": _INT,
            "lost_total": _INT,
            "truncated": _BOOL,
            "count_evidence": {
                "stats_entered": _INT_OR_NULL,
                "stats_returned": _INT_OR_NULL,
                "raw_calls": _INT_OR_NULL,
            },
            "crosscheck_holds": _BOOL,
        }),
        "detailed_resources": ("maybe", {
            "profile": ("enum", DETAILED_PROFILES),
            "possible_cpus": _INT,
            "component_payload_bytes": _INT,
            "static_singles_links": _INT,
        }),
    }


def validate_public_record(public, allowed_counters, path="public"):
    """Refuse any public record outside the upload schema. Total check."""
    _check_object(_public_record_schema(), public, allowed_counters, path)
    return public


def validate_public_matrix(public, allowed_counters):
    """Refuse any public matrix outside the upload schema. Total check."""
    public = _require_dict(public, "public-matrix")
    if set(public) != {"schema", "harness_git_rev",
                       "observer_binary_digest", "records"}:
        _refuse("public-matrix", "exactly the schema keys")
    if public["schema"] != PUBLIC_MATRIX_SCHEMA:
        _refuse("public-matrix.schema", PUBLIC_MATRIX_SCHEMA)
    _require_sha(public["harness_git_rev"], "public-matrix.harness_git_rev")
    _check_scalar("digest", public["observer_binary_digest"],
                  allowed_counters, "public-matrix.observer_binary_digest")
    records = _require_dict(public["records"], "public-matrix.records")
    if not records:
        _refuse("public-matrix.records", "at least one cell record")
    for key, cell in records.items():
        validate_public_record(cell, allowed_counters,
                               f"public-matrix.records.{key}")
        condition = cell["condition"]
        if key != condition["scope"] + "/" + condition["mode"]:
            _refuse(f"public-matrix.records.{key}", "scope/mode identity")
    return public


def load_allowed_counters():
    """Counter names the public schema accepts.

    The union of the canonical oracle COUNTERS and the embedded
    fallback: the measurement stamps which source it used, and either
    may name the record's counters. When the oracle import fails, only
    the embedded names validate — an oracle-sourced record then refuses
    instead of publishing unenumerated keys.
    """
    script_dir = Path(__file__).resolve().parent

    def load_names(filename, attribute):
        spec = importlib.util.spec_from_file_location(
            "public_matrix_" + attribute.lower(), script_dir / filename)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        names = tuple(getattr(module, attribute))
        if not names or not all(isinstance(name, str) for name in names):
            raise PublicRenderError(f"{filename}:{attribute} is not str tuple")
        return names

    try:
        allowed = set(load_names("system-scope-measure.py",
                                 "EMBEDDED_COUNTERS"))
    except Exception as error:  # noqa: BLE001 - message carries the cause
        raise PublicRenderError(
            f"embedded counter names unreadable: {error}")
    try:
        allowed.update(load_names("check-capture-evidence.py", "COUNTERS"))
    except Exception:  # noqa: BLE001 - embedded-only validation is the point
        pass
    return frozenset(allowed)


def assemble_matrices(cells, *, harness_git_rev, observer_identity,
                      allowed_counters):
    """Build the local matrix and its schema-checked public copy."""
    _require_sha(harness_git_rev, "harness_git_rev")
    observer_identity = _require_dict(observer_identity, "observer.identity")
    digest = _require_digest(observer_identity.get("sha256"),
                             "observer.identity.sha256")
    if not cells:
        raise PublicRenderError("no cell records: refusing an empty matrix")
    local_records, public_records = {}, {}
    for key in sorted(cells):
        record = cells[key]
        condition = _require_dict(record.get("condition"), f"{key}.condition")
        scope = _require_enum(condition.get("scope"), SCOPES,
                              f"{key}.condition.scope")
        mode = _require_enum(condition.get("mode"), MODES,
                             f"{key}.condition.mode")
        if key != scope + "/" + mode:
            _refuse(key, "scope/mode identity")
        local_records[key] = record
        public_records[key] = validate_public_record(
            render_public_record(record, harness_git_rev, allowed_counters,
                                 key),
            allowed_counters, f"public.{key}")
    local = {
        "schema": LOCAL_MATRIX_SCHEMA,
        "harness_git_rev": harness_git_rev,
        "observer_source_revision": None,
        "observer_binary_identity": observer_identity,
        "records": local_records,
    }
    public = validate_public_matrix({
        "schema": PUBLIC_MATRIX_SCHEMA,
        "harness_git_rev": harness_git_rev,
        "observer_binary_digest": "sha256:" + digest,
        "records": public_records,
    }, allowed_counters)
    return local, public


def main(argv):
    parser = argparse.ArgumentParser(
        description="Assemble matrix.json and render public-matrix.json.")
    parser.add_argument("--work", required=True)
    parser.add_argument("--harness-git-rev", required=True)
    args = parser.parse_args(argv)
    work = Path(args.work)
    try:
        cells = {}
        for path in sorted(work.glob("*/record.json")):
            with open(path, encoding="utf-8") as handle:
                record = json.load(handle)
            condition = record.get("condition", {})
            key = str(condition.get("scope")) + "/" + str(condition.get("mode"))
            cells[key] = record
        with open(work / "observer.identity.json",
                  encoding="utf-8") as handle:
            observer_identity = json.load(handle)
        local, public = assemble_matrices(
            cells, harness_git_rev=args.harness_git_rev,
            observer_identity=observer_identity,
            allowed_counters=load_allowed_counters())
    except (OSError, ValueError) as error:
        print(f"assemble-system-scope-matrix: refusing: {error}", file=sys.stderr)
        return 1
    except PublicRenderError as error:
        print(f"assemble-system-scope-matrix: refusing: {error}", file=sys.stderr)
        return 1
    matrix_path = work / "matrix.json"
    public_path = work / "public-matrix.json"
    with open(matrix_path, "w", encoding="utf-8") as handle:
        json.dump(local, handle, indent=2, allow_nan=False)
    with open(public_path, "w", encoding="utf-8") as handle:
        json.dump(public, handle, indent=2, allow_nan=False)
        handle.write("\n")
    try:
        print(f"matrix: {matrix_path}", flush=True)
        print(f"public-matrix: {public_path}", flush=True)
    except BrokenPipeError:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
