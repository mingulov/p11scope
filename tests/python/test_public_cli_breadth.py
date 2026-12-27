# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Public CLI breadth oracles: exact run, cgroup, counter, select, ia32, trace loss.

Covers WP-4 new cells and strengthened oracles. All expectations are
independent: ledgers are synthetic, provider identity is pinned, and trace
streams are constructed to satisfy the loss identity from
system-scope-measure.py.
"""

import json
import os
import re
import runpy
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources
ORACLE = ROOT / "scripts/public-cli-oracle.py"
_ORACLE_MOD = runpy.run_path(str(ORACLE))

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
PROFILE_ONLY_FIELDS = ("interface_selection", "attach_mechanisms")
PROFILE_FIELDS = PROFILE_ONLY_FIELDS + (
    "pid_descendant_gaps", "multi_rebuild_gaps",
    "pid_descendant_gaps_admitted",
    "member_stop_attached", "member_stop_unattached",
    "learned_staged_files", "learned_event_loss",
    "learned_cap_skipped", "learned_proof_gaps")


def provider_pin():
    return dict(OWNED,
                file_identity={"dev": [0, 38], "ino": 71, "size": 8192,
                               "mtime_ns": 123, "ctime_ns": 456},
                mapping={"dev": [8, 1], "ino": 71, "file_offset": 0,
                         "length": 4096, "permissions": "r--p"})


# The engine's live stale-deferral mark (src/discovery/engine.rs
# `queue_retirement_within`): filed when the retained pin re-reads
# Current or unprovable — the process is still live — while the view
# stays retained for the next pass.
LIVE_DEFERRAL_INTERNAL_REASON = (
    "a stale generation report was contradicted or unprovable on pin "
    "recheck; retirement deferred")


def producer_render_source():
    return splitsources.read("src/render.rs")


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


def inputs(*, metrics=False, scope="pid", calls=None, cell="profile-pid"):
    if calls is None:
        calls = 500 if scope == "system" else 7
    targets = [{"name": name, "dev": [8, 1], "ino": 71,
                "file_offset": 4096 + i * 16} for i, name in enumerate(NAMES)]
    report = {"schema": "p11scope/observed-profile/v3",
              "lane": "profile", "capture": {"scope": scope, "mode": "profile"},
              "functions": [{"names": [name], "calls": calls, "errors": 0, "in_flight": 0, "pending_returns": 0,
                             "module": dict(OWNED), "module_ambiguous": False, "module_unresolved": False,
                             "target": {"object": dict(OWNED),
                                        "file_offset": 4096 + i * 16}}
                            for i, name in enumerate(NAMES)],
              "evidence": {"completeness": "COMPLETE", "verdict_detail": "clean_proven",
                           "in_flight_at_end": 0, "event_loss": 0,
                           "discovery": [dict(OWNED, path="/owned.so", tables=[{}])],
                           "modules_skipped": []}}
    report["evidence"].update({key: 0 for key in LOSS_COUNTERS + VERDICT_COUNTERS})
    report["evidence"].update(
        slots=6, scan_unavailable=None, attach_failures=[], skipped=[], surfaces=[], aliased=[],
        interface_list="absent", provider_changed=False, templates_truncated=False,
        pause="none", pause_attempts=0, pause_confirmed=0,
        scheduling={"terminal_drain_truncated": False, "sink_dropped_bytes": 0},
        loader_discovery={"strategies": {"debug_state_every_hit": 0, "dlopen_return": 0, "unavailable": 0},
                          "dlopen_timing": {"qualified_pre_constructor": 0, "known_pre_relocation": 0,
                                            "unproven": 0, "none": 0, "pause_protected": 0},
                          "initial_set_timing": {"qualified_pre_constructor": 0, "known_pre_relocation": 0,
                                                 "unproven": 0, "none": 0, "pause_protected": 0},
                          "initial_set_capture": {"eligible": 0, "none": 0, "pause_protected": 0},
                          "state_read_failures": 0, "hits": 0, "benign_hits": 0},
        pid_namespace={"observer": "initial", "kernel_pids": "initial", "proc_pids": "observer"},
        drain_proven=True, stop_quiescence={"state": "proven", "post_q_events": False, "post_q_discovery": False})
    report["evidence"]["gap_classes"] = {
        "observation": {"status": "exact", "causes": []},
        "attribution": {"status": "attested", "causes": []},
        "semantics": {"status": "complete", "causes": []},
        "open_calls": 0, "settlement": "proven", "stdout_data_sink": False}
    report["evidence"]["kernel_control"] = {
        "capture_halted": False, "owner_poison": [], "owner_admission_failures": 0,
        "identity_unavailable": 0, "identity_budget_exhausted": False,
        "root_affiliation_failures": []}
    report["evidence"].update(
        interface_selection={"selection_truncated": False, "providers": [],
                             "standard_exports": [], "inventory_surfaces": [], "tuples": []},
        attach_mechanisms=["per-offset"],
        attach_backend={"selection": "singles", "fallback": None,
                        "scope_filter": None if scope in ("system", "cgroup") else "perf-task+bpf"},
        pid_descendant_gaps=0, multi_rebuild_gaps=0,
        pid_descendant_gaps_admitted=0,
        member_stop_attached=0, member_stop_unattached=0,
        learned_staged_files=0, learned_event_loss=0,
        learned_cap_skipped=0, learned_proof_gaps=0)
    if metrics:
        report["schema"] = "p11scope/observed-profile/v3-metrics"
        report["lane"] = report["capture"]["mode"] = "metrics"
        for key in PROFILE_ONLY_FIELDS:
            del report["evidence"][key]
    ledger = ["TARGET " + json.dumps(row) for row in targets]
    ledger += ["READY pid=123", "LEDGER " + json.dumps({
        "schema": "p11scope/public-cli-ledger/v1", "pid": 123, "complete": True,
        "functions": [{"name": name, "attempts": calls, "successful": calls}
                      for name in NAMES]})]
    receipt = {"schema": "p11scope/public-cli-receipt/v1", "cell": cell,
               "scope": scope, "count_domain": "owned-provider",
               "launched_pid": 123, "generation": 456,
               "ready_pid": 123, "ready_generation": 456,
               "workload_ready": True, "capture_ready": True, "gate_released": True,
               "observer_exit": 0, "workload_exit": 0, "ledger_complete": True,
               "provider_before": provider_pin(), "provider_after": provider_pin()}
    return report, ledger, receipt


def trace_stream(*, calls_per_function=7, lost=0, event_loss=0, semantic_failures=0,
                 truncated=False, stats_returned=None, raw_calls=None):
    total = calls_per_function * len(NAMES)
    if stats_returned is None:
        stats_returned = total
    if raw_calls is None:
        raw_calls = total - event_loss if semantic_failures == 0 else total - event_loss
    lines = ["CAPTURE privacy=allowlisted"]
    seq = 0
    for name in NAMES:
        for _ in range(calls_per_function):
            seq += 1
            lines.append(f"00:00:{seq // 60:02d}.{seq % 60:06d} pid 123 tid 456 {name} -> CKR_OK 1.0us")
    if lost:
        lines.append(f"LOST {lost} events")
    if truncated:
        lines.append("TRUNCATED at 100 events")
    lines.append("COUNT_EVIDENCE " + json.dumps({
        "stats_entered": stats_returned, "stats_returned": stats_returned, "raw_calls": raw_calls}))
    _, _, receipt_evidence = inputs_for_evidence()
    ev = receipt_evidence
    ev["event_loss"] = event_loss
    ev["semantic_capture_failures"] = semantic_failures
    ev["trace_truncated"] = truncated
    ev["final_drain"] = True
    if event_loss == 0 and not truncated:
        ev["completeness"] = "COMPLETE"
        ev["verdict_detail"] = "clean_proven"
    else:
        ev["completeness"] = "PARTIAL"
        ev["verdict_detail"] = "attribution_only"
        ev["gap_classes"]["attribution"] = {"status": "withheld", "causes": ["trace_text"]}
    lines.append("EVIDENCE " + json.dumps(ev))
    return "\n".join(lines) + "\n"


def inputs_for_evidence():
    report, ledger, receipt = inputs()
    return report, ledger, report["evidence"]


MT_NAMES = ("C_GenerateRandom", "C_DigestInit", "C_DigestUpdate", "C_DigestFinal",
            "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal", "C_GetSessionInfo")
MT_BOGUS_RV = 0xB3  # CKR_SESSION_HANDLE_INVALID from a bogus session handle
# Live per-cell workload shape from qualify-public-cli.sh: mt-metrics/mt-errors/
# mt-trace/counter-latency-mt run 8 sessions-mode threads, mt-shared runs 32
# threads on one shared session, mt-churn runs two 32-thread generations,
# mt-system runs 4 processes x 8 sessions-mode threads.
MT_SCAFFOLD_OPENS = {"mt-metrics": 8, "mt-errors": 8, "mt-shared": 1, "mt-churn": 64,
                     "mt-trace": 8, "counter-latency-mt": 8, "mt-system": 32}
MT_SYSTEM_CHILDREN = (124, 125, 126, 127)


def mt_rv_key(rv):
    return "0x%016x" % rv


def mt_row_ledger(name, calls, errors):
    row = {"name": name, "attempts": calls, "successful": calls - errors,
           "rv_counts": {mt_rv_key(0): calls - errors}}
    if errors:
        row["rv_counts"][mt_rv_key(MT_BOGUS_RV)] = errors
    return row


def inputs_mt(*, metrics=False, scope="pid", calls=24, errors=0, cell):
    targets = [{"name": name, "dev": [8, 1], "ino": 71,
                "file_offset": 4096 + i * 16} for i, name in enumerate(MT_NAMES)]
    report = {"schema": "p11scope/observed-profile/v3",
              "lane": "profile", "capture": {"scope": scope, "mode": "profile"},
              "functions": [{"names": [name], "calls": calls,
                             "errors": errors if i == 0 else 0,
                             "in_flight": 0, "pending_returns": 0,
                             "module": dict(OWNED), "module_ambiguous": False, "module_unresolved": False,
                             "rv_counts": dict(mt_row_ledger(name, calls, errors if i == 0 else 0)["rv_counts"]),
                             "target": {"object": dict(OWNED),
                                        "file_offset": 4096 + i * 16}}
                            for i, name in enumerate(MT_NAMES)],
              "evidence": {"completeness": "COMPLETE", "verdict_detail": "clean_proven",
                           "in_flight_at_end": 0, "event_loss": 0,
                           "discovery": [dict(OWNED, path="/owned.so", tables=[{}])],
                           "modules_skipped": []}}
    report["evidence"].update({key: 0 for key in LOSS_COUNTERS + VERDICT_COUNTERS})
    report["evidence"].update(
        slots=8, scan_unavailable=None, attach_failures=[], skipped=[], surfaces=[], aliased=[],
        interface_list="absent", provider_changed=False, templates_truncated=False,
        pause="none", pause_attempts=0, pause_confirmed=0,
        scheduling={"terminal_drain_truncated": False, "sink_dropped_bytes": 0},
        loader_discovery={"strategies": {"debug_state_every_hit": 0, "dlopen_return": 0, "unavailable": 0},
                          "dlopen_timing": {"qualified_pre_constructor": 0, "known_pre_relocation": 0,
                                            "unproven": 0, "none": 0, "pause_protected": 0},
                          "initial_set_timing": {"qualified_pre_constructor": 0, "known_pre_relocation": 0,
                                                 "unproven": 0, "none": 0, "pause_protected": 0},
                          "initial_set_capture": {"eligible": 0, "none": 0, "pause_protected": 0},
                          "state_read_failures": 0, "hits": 0, "benign_hits": 0},
        pid_namespace={"observer": "initial", "kernel_pids": "initial", "proc_pids": "observer"},
        drain_proven=True, stop_quiescence={"state": "proven", "post_q_events": False, "post_q_discovery": False})
    report["evidence"]["gap_classes"] = {
        "observation": {"status": "exact", "causes": []},
        "attribution": {"status": "attested", "causes": []},
        "semantics": {"status": "complete", "causes": []},
        "open_calls": 0, "settlement": "proven", "stdout_data_sink": False}
    report["evidence"]["kernel_control"] = {
        "capture_halted": False, "owner_poison": [], "owner_admission_failures": 0,
        "identity_unavailable": 0, "identity_budget_exhausted": False,
        "root_affiliation_failures": []}
    report["evidence"].update(
        interface_selection={"selection_truncated": False, "providers": [],
                             "standard_exports": [], "inventory_surfaces": [], "tuples": []},
        attach_mechanisms=["per-offset"],
        attach_backend={"selection": "singles", "fallback": None,
                        "scope_filter": None if scope == "system" else "perf-task+bpf"},
        pid_descendant_gaps=0, multi_rebuild_gaps=0,
        pid_descendant_gaps_admitted=0,
        member_stop_attached=0, member_stop_unattached=0,
        learned_staged_files=0, learned_event_loss=0,
        learned_cap_skipped=0, learned_proof_gaps=0)
    if metrics:
        report["schema"] = "p11scope/observed-profile/v3-metrics"
        report["lane"] = report["capture"]["mode"] = "metrics"
        for key in PROFILE_ONLY_FIELDS:
            del report["evidence"][key]
    ledger = ["TARGET " + json.dumps(row) for row in targets]
    if cell == "mt-system":
        ledger += ["CHILD pid=%d" % pid for pid in MT_SYSTEM_CHILDREN]
    ledger += ["READY pid=123", "LEDGER " + json.dumps({
        "schema": "p11scope/public-cli-ledger/v2", "pid": 123, "complete": True,
        "functions": [mt_row_ledger(name, calls, errors if i == 0 else 0)
                      for i, name in enumerate(MT_NAMES)]})]
    opens = MT_SCAFFOLD_OPENS[cell]
    ledger += ["SCAFFOLD " + json.dumps({"opens_attempted": opens, "opens_ok": opens,
                                        "closes": opens, "finalizes": 1})]
    receipt = {"schema": "p11scope/public-cli-receipt/v1", "cell": cell,
               "scope": scope, "count_domain": "owned-provider",
               "launched_pid": 123, "generation": 456,
               "ready_pid": 123, "ready_generation": 456,
               "workload_ready": True, "capture_ready": True, "gate_released": True,
               "observer_exit": 0, "workload_exit": 0, "ledger_complete": True,
               "provider_before": provider_pin(), "provider_after": provider_pin()}
    return report, ledger, receipt


def mutate_mt_ledger(ledger, index, *, attempts=None, successful=None, rv_counts=None):
    for pos, line in enumerate(ledger):
        if line.startswith("LEDGER "):
            break
    else:
        raise AssertionError("no LEDGER record to mutate")
    payload = json.loads(ledger[pos][len("LEDGER "):])
    row = payload["functions"][index]
    if attempts is not None:
        row["attempts"] = attempts
    if successful is not None:
        row["successful"] = successful
    if rv_counts is not None:
        row["rv_counts"] = rv_counts
    ledger[pos] = "LEDGER " + json.dumps(payload)


def mutate_mt_scaffold(ledger, **fields):
    for pos, line in enumerate(ledger):
        if line.startswith("SCAFFOLD "):
            break
    else:
        raise AssertionError("no SCAFFOLD record to mutate")
    payload = json.loads(ledger[pos][len("SCAFFOLD "):])
    payload.update(fields)
    ledger[pos] = "SCAFFOLD " + json.dumps(payload)


def drop_mt_lines(ledger, prefix):
    kept = [line for line in ledger if not line.startswith(prefix)]
    assert len(kept) < len(ledger), "no %s record to drop" % prefix
    ledger[:] = kept


def trace_stream_mt(*, calls_per_function=8, lost=0, event_loss=0, semantic_failures=0,
                    truncated=False, stats_returned=None, raw_calls=None):
    total = calls_per_function * len(MT_NAMES)
    if stats_returned is None:
        stats_returned = total
    if raw_calls is None:
        raw_calls = total - event_loss
    lines = ["CAPTURE privacy=allowlisted"]
    seq = 0
    for name in MT_NAMES:
        for _ in range(calls_per_function):
            seq += 1
            lines.append(f"00:00:{seq // 60:02d}.{seq % 60:06d} pid 123 tid 456 {name} -> CKR_OK 1.0us")
    if lost:
        lines.append(f"LOST {lost} events")
    if truncated:
        lines.append("TRUNCATED at 100 events")
    lines.append("COUNT_EVIDENCE " + json.dumps({
        "stats_entered": stats_returned, "stats_returned": stats_returned, "raw_calls": raw_calls}))
    _, _, ev = inputs_for_evidence()
    ev["event_loss"] = event_loss
    ev["semantic_capture_failures"] = semantic_failures
    ev["trace_truncated"] = truncated
    ev["final_drain"] = True
    if event_loss == 0 and not truncated:
        ev["completeness"] = "COMPLETE"
        ev["verdict_detail"] = "clean_proven"
    else:
        ev["completeness"] = "PARTIAL"
        ev["verdict_detail"] = "attribution_only"
        ev["gap_classes"]["attribution"] = {"status": "withheld", "causes": ["trace_text"]}
    lines.append("EVIDENCE " + json.dumps(ev))
    return "\n".join(lines) + "\n"


class BreadthTests(unittest.TestCase):
    def run_case(self, mutate=None, *, cell, want=0, report_text=None,
                 allow_66_discovery_gap=False, allow_pid_descendant_gaps=False,
                 run_id=None):
        metrics = cell in {"metrics-pid", "metrics-cgroup"} or cell.startswith("counter-") or cell.startswith("select-endpoint-")
        scope = "system" if cell.endswith("-system") or cell == "system" else ("cgroup" if "cgroup" in cell else "pid")
        # Run-tree (v0.7.0): owned runs capture at cgroup scope; sigint
        # still attaches to one PID (profile --pid, not run).
        if cell in {"run-short", "run-cover", "run-ia32"}:
            scope = "cgroup"
        if cell in {"run-short", "run-cover", "run-ia32", "sigint"}:
            metrics = False
        report, ledger, receipt = inputs(metrics=metrics, scope=scope, cell=cell)
        if cell in {"run-short", "run-cover", "run-ia32"}:
            report["evidence"].update(pause="sigstop", pause_attempts=1, pause_confirmed=1, pause_partial=0)
            report["evidence"]["child_still_running"] = False
        if cell.startswith("counter-") or cell.startswith("select-endpoint-"):
            mode = "counts"
            if "timestamps" in cell:
                mode = "timestamps"
            elif "latency" in cell:
                mode = "latency"
            report["evidence"]["counter_collection"] = {
                "mode": mode, "generation": 1,
                "read_window": {"started_ns": 100, "finished_ns": 200},
                "status": "fresh", "health": {"saturated": False, "contended": False},
                "discontinuity": False, "failure": None}
            for row in report["functions"]:
                if mode == "counts":
                    row["latency_ns"] = None
                elif mode == "timestamps":
                    row["latency_ns"] = {"approximate": False, "p50": None, "p95": None, "p99": None,
                                         "total": 1000, "max": 100}
                else:
                    row["latency_ns"] = {"approximate": True, "p50": 50, "p95": 90, "p99": 95,
                                         "total": 1000, "max": 100}
        if cell == "select-endpoint-pid":
            report["evidence"]["counter_collection"]["mode"] = "counts"
            for row in report["functions"]:
                row["latency_ns"] = None
            selected = {"slot": 2, "object": 0, "file_offset": 4096 + 2 * 16,
                        "entered": 7, "returned": 7, "errors": 0, "rv_counts": {"0": 7}}
            idle = {"slot": 5, "object": 0, "file_offset": 4096 + 5 * 16,
                    "entered": 0, "returned": 0, "errors": 0, "rv_counts": {}}
            report["evidence"]["selected_detail"] = {
                "selection": {"endpoint": "C_Digest", "slot": 2, "file_offset": 4096 + 2 * 16,
                              "names": ["C_Digest"]},
                "events": [],
                "detail": {"scope": "detail", "unit": "calls", "mode": "counts",
                           "detail_generation": 1, "mode_mixed": False,
                           "rows": [dict(selected)]},
                "aggregate": {"scope": "broad", "unit": "calls", "mode": "counts",
                              "seq_before": 1, "seq_after": 2, "mode_mixed": False,
                              "rows": [dict(selected), idle]}}
        if cell == "select-endpoint-system":
            report["evidence"]["counter_collection"]["mode"] = "counts"
            for row in report["functions"]:
                row["latency_ns"] = None
            report["evidence"]["selected_detail"] = {
                "selection": {"endpoint": "C_Digest", "refusal": "promotion_scope_unsupported"},
                "events": []}
        if mutate:
            mutate(report, ledger, receipt)
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            paths = {}
            for key, value in (("report", report), ("receipt", receipt)):
                paths[key] = tmp / key
                text = json.dumps(value)
                if report_text is not None and key == "report":
                    text = report_text
                paths[key].write_text(text)
            paths["ledger"] = tmp / "ledger"
            paths["ledger"].write_text("\n".join(ledger) + "\n")
            args = [sys.executable, "-I", str(ORACLE),
                    "--cell", cell, *sum((["--" + key, str(path)]
                                         for key, path in paths.items()), [])]
            if allow_66_discovery_gap:
                args.append("--allow-66-discovery-gap")
            if allow_pid_descendant_gaps:
                args.append("--allow-pid-descendant-gaps")
            if run_id is not None:
                args += ["--run-id", run_id, "--known-failing-sidecar",
                         str(tmp / f"{cell}.typed-failure.json")]
            proc = subprocess.run(args, capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, want, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["cell"], cell)
        self.assertEqual(result["pass"], want == 0)
        return result

    def test_run_short_exact_passes_with_confirmed_pause(self):
        self.run_case(cell="run-short")

    def test_run_short_pause_none_fails(self):
        self.run_case(lambda d, l, r: d["evidence"].update(pause="none", pause_attempts=0, pause_confirmed=0),
                      cell="run-short", want=1)

    def test_run_short_pause_partial_fails(self):
        def mutate(d, l, r):
            d["evidence"].update(pause="partial", pause_attempts=1, pause_confirmed=0, pause_partial=1,
                                 completeness="PARTIAL", verdict_detail="concrete_gap")
            d["evidence"]["gap_classes"]["observation"] = {"status": "lossy", "causes": ["pause_partial"]}
        self.run_case(mutate, cell="run-short", want=1)

    def test_run_short_count_drift_fails(self):
        self.run_case(lambda d, l, r: d["functions"][0].update(calls=6),
                      cell="run-short", want=1)

    def test_run_cover_exact_passes(self):
        self.run_case(cell="run-cover")

    def test_run_ia32_exact_passes(self):
        self.run_case(cell="run-ia32")

    def test_sigint_exact_passes(self):
        self.run_case(cell="sigint")

    def test_sigint_partial_attribution_only_with_proven_drain_passes(self):
        def mutate(d, l, r):
            d["evidence"].update(completeness="PARTIAL", verdict_detail="attribution_only",
                                 semantic_unverified_slots=68)
            d["evidence"]["gap_classes"]["attribution"] = {"status": "withheld",
                                                           "causes": ["semantic_unverified_slots"]}
            d["evidence"]["gap_classes"]["semantics"] = {"status": "not_applicable", "causes": []}
        self.run_case(mutate, cell="sigint")

    def test_sigint_count_drift_fails(self):
        self.run_case(lambda d, l, r: d["functions"][0].update(calls=6),
                      cell="sigint", want=1)

    def test_sigint_unproven_drain_fails(self):
        def mutate(d, l, r):
            d["evidence"].update(drain_proven=False, completeness="PARTIAL",
                                 verdict_detail="clean_but_unproven")
            d["evidence"]["stop_quiescence"]["state"] = "unproven"
            d["evidence"]["gap_classes"]["settlement"] = "unproven"
        self.run_case(mutate, cell="sigint", want=1)

    def test_sigint_lossy_observation_fails(self):
        self.run_case(lambda d, l, r: d["evidence"]["gap_classes"]["observation"].update(status="lossy", causes=["event_loss"]),
                      cell="sigint", want=1)

    def test_profile_cgroup_exact_passes(self):
        self.run_case(cell="profile-cgroup")

    def test_profile_cgroup_wrong_scope_fails(self):
        self.run_case(lambda d, l, r: d["capture"].update(scope="pid"),
                      cell="profile-cgroup", want=1)

    def test_profile_cgroup_count_drift_fails(self):
        self.run_case(lambda d, l, r: d["functions"][0].update(calls=6),
                      cell="profile-cgroup", want=1)

    def test_metrics_cgroup_exact_shape_fails_until_fork_proof(self):
        # C9/A2 (KI-38 pin, assertion change): the old exact shape
        # (no gap) now FAILS for metrics-cgroup. The engine always
        # counts the fork child as one pid_descendant_gaps, so a
        # build that hides the gap again must not pass.
        result = self.run_case(cell="metrics-cgroup", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_counter_counts_pid_exact_passes(self):
        self.run_case(cell="counter-counts-pid")

    def test_counter_counts_pid_stale_collection_fails(self):
        def mutate(d, l, r):
            d["evidence"]["counter_collection"].update(status="stale", health=None, failure="topology")
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["evidence"]["gap_classes"]["observation"] = {"status": "lossy", "causes": ["counter_collection"]}
        self.run_case(mutate, cell="counter-counts-pid", want=1)

    def test_counter_timestamps_pid_exact_passes(self):
        self.run_case(cell="counter-timestamps-pid")

    def test_counter_timestamps_pid_zero_timing_fails(self):
        def mutate(d, l, r):
            for row in d["functions"]:
                row["latency_ns"].update(total=0, max=0)
        self.run_case(mutate, cell="counter-timestamps-pid", want=1)

    def test_counter_latency_pid_exact_passes(self):
        self.run_case(cell="counter-latency-pid")

    def test_counter_latency_pid_missing_percentiles_fails(self):
        def mutate(d, l, r):
            for row in d["functions"]:
                row["latency_ns"].update(p50=None, p95=None, p99=None)
        self.run_case(mutate, cell="counter-latency-pid", want=1)

    def test_counter_counts_system_exact_passes(self):
        self.run_case(cell="counter-counts-system")

    def test_counter_timestamps_system_exact_passes(self):
        self.run_case(cell="counter-timestamps-system")

    def test_counter_latency_system_exact_passes(self):
        self.run_case(cell="counter-latency-system")

    def test_select_endpoint_pid_closed_window_exact_passes(self):
        result = self.run_case(cell="select-endpoint-pid")
        self.assertIn("owned-provider", result["qualification"])

    def test_select_endpoint_pid_refusal_fails(self):
        self.run_case(lambda d, l, r: d["evidence"]["selected_detail"]["selection"].update(refusal="bundle_unavailable"),
                      cell="select-endpoint-pid", want=1)

    def test_select_endpoint_pid_detail_drift_fails(self):
        def mutate(d, l, r):
            d["evidence"]["selected_detail"]["detail"]["rows"][0]["returned"] = 6
        self.run_case(mutate, cell="select-endpoint-pid", want=1)

    def test_select_endpoint_pid_missing_detail_fails(self):
        def mutate(d, l, r):
            del d["evidence"]["selected_detail"]["detail"]
        self.run_case(mutate, cell="select-endpoint-pid", want=1)

    def test_select_endpoint_pid_lineage_fails(self):
        def mutate(d, l, r):
            d["evidence"]["selected_detail"]["lineage"] = {"drift": None}
        self.run_case(mutate, cell="select-endpoint-pid", want=1)

    def test_select_endpoint_pid_aggregate_missing_slot_fails(self):
        def mutate(d, l, r):
            rows = d["evidence"]["selected_detail"]["aggregate"]["rows"]
            del rows[0]
        self.run_case(mutate, cell="select-endpoint-pid", want=1)

    def test_select_endpoint_pid_count_drift_fails(self):
        self.run_case(lambda d, l, r: d["functions"][0].update(calls=6),
                      cell="select-endpoint-pid", want=1)

    def test_select_endpoint_system_refuses_scope(self):
        self.run_case(cell="select-endpoint-system")

    def test_select_endpoint_system_with_slot_fails(self):
        def mutate(d, l, r):
            d["evidence"]["selected_detail"]["selection"].update(slot=2, file_offset=4128, names=["C_Digest"])
        self.run_case(mutate, cell="select-endpoint-system", want=1)

    def test_profile_pid_ia32_exact_passes(self):
        self.run_case(cell="profile-pid-ia32")

    def test_trace_pid_loss_identity_passes_as_smoke(self):
        text = trace_stream(calls_per_function=7)
        self.run_case(cell="trace-pid", want=2, report_text=text)

    def test_trace_pid_partial_attribution_only_passes_as_smoke(self):
        text = trace_stream(calls_per_function=7)
        lines = text.splitlines(keepends=True)
        for i, line in enumerate(lines):
            if line.startswith("EVIDENCE "):
                ev = json.loads(line[9:])
                ev["completeness"] = "PARTIAL"
                ev["verdict_detail"] = "attribution_only"
                ev["gap_classes"]["attribution"] = {"status": "withheld", "causes": ["trace_text"]}
                lines[i] = "EVIDENCE " + json.dumps(ev) + "\n"
        self.run_case(cell="trace-pid", want=2, report_text="".join(lines))

    def test_trace_pid_broken_loss_identity_fails(self):
        text = trace_stream(calls_per_function=7, event_loss=1, lost=0)
        self.run_case(cell="trace-pid", want=1, report_text=text)

    def test_trace_pid_wrong_line_count_fails(self):
        text = trace_stream(calls_per_function=6)
        self.run_case(cell="trace-pid", want=1, report_text=text)

    def test_trace_cgroup_loss_identity_passes_as_smoke(self):
        text = trace_stream(calls_per_function=7)
        self.run_case(cell="trace-cgroup", want=2, report_text=text)

    def test_trace_cgroup_broken_loss_identity_fails(self):
        text = trace_stream(calls_per_function=7, event_loss=1, lost=0)
        self.run_case(cell="trace-cgroup", want=1, report_text=text)


GAP_66_RECORD = {"name": "discovery subject", "reason": "discovery unavailable"}


def gap_66(report, ledger, receipt):
    """The exact 6.6 transient shape: exact counts plus one named honest gap."""
    report["evidence"]["gap_classes"]["observation"] = {
        "status": "lossy", "causes": ["skipped"]}
    report["evidence"]["skipped"] = [dict(GAP_66_RECORD)]
    report["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")


class SelectEndpoint66GapTests(unittest.TestCase):
    """6.6 select-endpoint-system transient: disclose exactly the named gap.

    The 6.6 vng leg rarely reports PARTIAL with one redacted discovery
    skip while every count stays exact; the harness passes
    --allow-66-discovery-gap on 6.6 kernels only. The oracle must accept
    exactly that record and fail anything else.
    """
    run_case = BreadthTests.run_case

    def test_exact_gap_passes_with_disclosure_when_allowed(self):
        result = self.run_case(gap_66, cell="select-endpoint-system",
                               allow_66_discovery_gap=True)
        self.assertEqual(result["qualification"],
                         "owned-provider-counts-with-66-discovery-gap")
        self.assertIn("disclosed 6.6 discovery gap", result["detail"])
        self.assertIn("discovery subject/discovery unavailable", result["detail"])

    def test_exact_gap_passes_strict_as_ambient_gap(self):
        # Ambient-skip lane 2026-11-10 (supersedes the strict-failure
        # pin): the lone named skip now qualifies strict scope-wide as
        # the honest ambient gap; the 6.6 flag only selects the
        # 66-transient qualification text.
        result = self.run_case(gap_66, cell="select-endpoint-system")
        self.assertEqual(result["qualification"],
                         "owned-provider-counts-with-ambient-gap")
        self.assertIn("honest ambient gap", result["detail"])

    def test_second_gap_record_fails_when_allowed(self):
        def mutate(d, l, r):
            gap_66(d, l, r)
            d["evidence"]["skipped"].append(dict(GAP_66_RECORD))
        result = self.run_case(mutate, cell="select-endpoint-system",
                               allow_66_discovery_gap=True, want=1)
        self.assertEqual(result["detail"], "lossy or unknown observation gap class")

    def test_other_gap_reason_fails_when_allowed(self):
        def mutate(d, l, r):
            gap_66(d, l, r)
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "manifest object unavailable"}]
        result = self.run_case(mutate, cell="select-endpoint-system",
                               allow_66_discovery_gap=True, want=1)
        self.assertEqual(result["detail"], "lossy or unknown observation gap class")

    def test_wrong_gap_name_fails_when_allowed(self):
        def mutate(d, l, r):
            gap_66(d, l, r)
            d["evidence"]["skipped"] = [
                {"name": "WRONG subject", "reason": "discovery unavailable"}]
        result = self.run_case(mutate, cell="select-endpoint-system",
                               allow_66_discovery_gap=True, want=1)
        self.assertEqual(result["detail"], "lossy or unknown observation gap class")

    def test_extra_gap_key_fails_when_allowed(self):
        def mutate(d, l, r):
            gap_66(d, l, r)
            d["evidence"]["skipped"] = [
                dict(GAP_66_RECORD, extra="smuggled")]
        result = self.run_case(mutate, cell="select-endpoint-system",
                               allow_66_discovery_gap=True, want=1)
        self.assertEqual(result["detail"], "lossy or unknown observation gap class")

    def test_extra_cause_fails_when_allowed(self):
        def mutate(d, l, r):
            gap_66(d, l, r)
            d["evidence"]["gap_classes"]["observation"]["causes"].append("event_loss")
        result = self.run_case(mutate, cell="select-endpoint-system",
                               allow_66_discovery_gap=True, want=1)
        self.assertEqual(result["detail"], "lossy or unknown observation gap class")

    def test_count_drift_with_gap_fails_when_allowed(self):
        def mutate(d, l, r):
            gap_66(d, l, r)
            d["functions"][0]["calls"] = 499
        result = self.run_case(mutate, cell="select-endpoint-system",
                               allow_66_discovery_gap=True, want=1)
        self.assertIn("owned target count differs", result["detail"])

    def test_gap_flag_ignored_on_other_system_cells(self):
        # Ambient-skip lane 2026-11-10: the flag stays select-endpoint
        # only (no 66-transient qualification here), but the lone
        # named skip now qualifies strict scope-wide as ambient.
        result = self.run_case(gap_66, cell="counter-counts-system",
                               allow_66_discovery_gap=True)
        self.assertEqual(result["qualification"],
                         "owned-provider-counts-with-ambient-gap")
        self.assertIn("honest ambient gap", result["detail"])

    def test_clean_cell_keeps_plain_qualification_when_allowed(self):
        result = self.run_case(cell="select-endpoint-system",
                               allow_66_discovery_gap=True)
        self.assertEqual(result["qualification"], "owned-provider-counts")

    def test_exit_ambient_with_deferral_mix_fails_with_66_flag(self):
        # The narrowed exit arm rejects a generic companion on the 6.6
        # leg too: an exit/deferral mix on select-endpoint-system with
        # the 66 flag stays red at the gap gate (it is neither the
        # single-generic 66 transient nor the all-exit shape).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "process exited mid-flight"},
                {"name": "discovery subject", "reason": "process exited mid-flight"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="select-endpoint-system",
                               allow_66_discovery_gap=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_exit_only_fails_with_66_flag(self):
        # The 6.6 flag discloses only the single-generic 66 transient:
        # an all-exit list on select-endpoint-system carries no exit
        # proof, so it stays red at the gap gate under the flag too.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [dict(exit_row), dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="select-endpoint-system",
                               allow_66_discovery_gap=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])


PROVIDER = r'''
#include <stdlib.h>
typedef unsigned long U;
U C_Initialize(void *a){(void)a;return 0;}
U C_Finalize(void *a){(void)a;return 0;}
U C_GetSlotList(unsigned char t,U *s,U *n){(void)t;s[0]=1;*n=1;return 0;}
U C_OpenSession(U a,U b,void *c,void*d,U*s){(void)a;(void)b;(void)c;(void)d;*s=1;return 0;}
U C_CloseSession(U s){(void)s;return 0;}
U C_Login(U s,U u,unsigned char*p,U n){(void)s;(void)u;(void)p;(void)n;return 0;}
U C_Logout(U s){(void)s;return 0;}
U C_GenerateRandom(U s,unsigned char*b,U n){(void)s;(void)b;(void)n;return 0;}
U C_DigestInit(U s,void*m){(void)s;(void)m;return 0;}
U C_Digest(U s,unsigned char*b,U n,unsigned char*o,U*l){(void)s;(void)b;(void)n;(void)o;*l=32;return 0;}
U C_FindObjectsInit(U s,void*t,U n){(void)s;(void)t;(void)n;return 0;}
U C_FindObjects(U s,U*o,U n,U*c){(void)s;(void)o;(void)n;*c=0;return 0;}
U C_FindObjectsFinal(U s){(void)s;return 0;}
struct { unsigned char version[8]; void *p[68]; } list={.version={2,40},.p={
 [0]=C_Initialize,[1]=C_Finalize,[4]=C_GetSlotList,[12]=C_OpenSession,
 [13]=C_CloseSession,[18]=C_Login,[19]=C_Logout,[26]=C_FindObjectsInit,
 [27]=C_FindObjects,[28]=C_FindObjectsFinal,[37]=C_DigestInit,[38]=C_Digest,[64]=C_GenerateRandom}};
U C_GetFunctionList(void**out){*out=&list;return 0;}
'''


PROVIDER_CONFLOG = r'''
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
typedef unsigned long U;
U C_Initialize(void *a){(void)a;
 const char *f=getenv("P11SCOPE_CONFLOG");
 if(f){FILE *h=fopen(f,"a");if(h){const char *c=getenv("SOFTHSM2_CONF");
  fprintf(h,"%d %s\n",(int)getpid(),c?c:"(unset)");fclose(h);}}
 return 0;}
U C_Finalize(void *a){(void)a;return 0;}
U C_GetSlotList(unsigned char t,U *s,U *n){(void)t;s[0]=1;*n=1;return 0;}
U C_OpenSession(U a,U b,void *c,void*d,U*s){(void)a;(void)b;(void)c;(void)d;*s=1;return 0;}
U C_CloseSession(U s){(void)s;return 0;}
U C_Login(U s,U u,unsigned char*p,U n){(void)s;(void)u;(void)p;(void)n;return 0;}
U C_Logout(U s){(void)s;return 0;}
U C_GenerateRandom(U s,unsigned char*b,U n){(void)s;(void)b;(void)n;return 0;}
U C_DigestInit(U s,void*m){(void)s;(void)m;return 0;}
U C_Digest(U s,unsigned char*b,U n,unsigned char*o,U*l){(void)s;(void)b;(void)n;(void)o;*l=32;return 0;}
U C_FindObjectsInit(U s,void*t,U n){(void)s;(void)t;(void)n;return 0;}
U C_FindObjects(U s,U*o,U n,U*c){(void)s;(void)o;(void)n;*c=0;return 0;}
U C_FindObjectsFinal(U s){(void)s;return 0;}
struct { unsigned char version[8]; void *p[68]; } list={.version={2,40},.p={
 [0]=C_Initialize,[1]=C_Finalize,[4]=C_GetSlotList,[12]=C_OpenSession,
 [13]=C_CloseSession,[18]=C_Login,[19]=C_Logout,[26]=C_FindObjectsInit,
 [27]=C_FindObjects,[28]=C_FindObjectsFinal,[37]=C_DigestInit,[38]=C_Digest,[64]=C_GenerateRandom}};
U C_GetFunctionList(void**out){*out=&list;return 0;}
'''


class ForkFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.storage = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls.storage.name)
        source = cls.tmp / "provider.c"; source.write_text(PROVIDER)
        cls.module = cls.tmp / "provider.so"
        subprocess.run(["gcc", "-shared", "-fPIC", "-O0", "-o", str(cls.module), str(source)], check=True)
        # -I serves the shared pkcs11-types.h the fixture includes.
        subprocess.run(["gcc", "-O1", "-I", str(ROOT / "tests/fixtures"),
                        "-o", str(cls.tmp / "cgroup-fork"),
                        str(ROOT / "tests/fixtures/public-cli/cgroup-fork.c"), "-ldl"], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.storage.cleanup()

    def test_fork_combined_ledger_and_child_line(self):
        gate = self.tmp / "gate"
        gate.touch()
        proc = subprocess.Popen([str(self.tmp / "cgroup-fork"), str(self.module), "3", "0", str(gate)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            stdout, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            stdout, _ = proc.communicate(timeout=5)
        lines = stdout.splitlines()
        targets = [json.loads(line[7:]) for line in lines if line.startswith("TARGET ")]
        self.assertEqual({row["name"] for row in targets}, set(NAMES))
        ready = [line for line in lines if line.startswith("READY pid=")]
        self.assertEqual(len(ready), 1)
        child = [line for line in lines if line.startswith("CHILD pid=")]
        self.assertEqual(len(child), 1)
        self.assertNotEqual(ready[0], child[0].replace("CHILD", "READY"))
        ledgers = [json.loads(line[7:]) for line in lines if line.startswith("LEDGER ")]
        self.assertEqual(len(ledgers), 1)
        self.assertTrue(ledgers[0]["complete"])
        for row in ledgers[0]["functions"]:
            self.assertEqual(row["attempts"], 6)
            self.assertEqual(row["successful"], 6)

    def test_fork_child_uses_own_token_conf(self):
        # Concurrent C_OpenSession/C_Login on one shared SoftHSM token
        # fails intermittently under the cgroup thundering herd, which
        # exits the workload nonzero and preempts the cell oracle. The
        # fork child therefore switches to its own pre-inited token conf
        # (the harness passes one per workload); the parent keeps the
        # inherited conf. Unset child conf keeps the old shared behavior.
        source = self.tmp / "provider-conflog.c"
        source.write_text(PROVIDER_CONFLOG)
        module = self.tmp / "provider-conflog.so"
        subprocess.run(["gcc", "-shared", "-fPIC", "-O0", "-o", str(module), str(source)],
                       check=True)
        gate = self.tmp / "gate-child-conf"
        gate.touch()
        conflog = self.tmp / "conflog"
        env = dict(os.environ, SOFTHSM2_CONF="conf-parent",
                   P11SCOPE_CGROUP_FORK_CHILD_CONF="conf-child",
                   P11SCOPE_CONFLOG=str(conflog))
        proc = subprocess.Popen([str(self.tmp / "cgroup-fork"), str(module), "3", "0", str(gate)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)
        try:
            stdout, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            stdout, _ = proc.communicate(timeout=5)
        parent = [line for line in stdout.splitlines() if line.startswith("READY pid=")][0]
        child = [line for line in stdout.splitlines() if line.startswith("CHILD pid=")][0]
        seen = {}
        for line in conflog.read_text().splitlines():
            pid, _, conf = line.partition(" ")
            seen[pid] = conf
        self.assertEqual(seen[parent.split("=")[1]], "conf-parent")
        self.assertEqual(seen[child.split("=")[1]], "conf-child")

    def test_fork_child_inherits_conf_when_unset(self):
        source = self.tmp / "provider-conflog.c"
        if not source.exists():
            source.write_text(PROVIDER_CONFLOG)
            subprocess.run(["gcc", "-shared", "-fPIC", "-O0", "-o",
                            str(self.tmp / "provider-conflog.so"), str(source)], check=True)
        module = self.tmp / "provider-conflog.so"
        gate = self.tmp / "gate-inherit-conf"
        gate.touch()
        conflog = self.tmp / "conflog-inherit"
        env = dict(os.environ, SOFTHSM2_CONF="conf-shared",
                   P11SCOPE_CONFLOG=str(conflog))
        env.pop("P11SCOPE_CGROUP_FORK_CHILD_CONF", None)
        proc = subprocess.Popen([str(self.tmp / "cgroup-fork"), str(module), "3", "0", str(gate)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)
        try:
            stdout, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            stdout, _ = proc.communicate(timeout=5)
        child = [line for line in stdout.splitlines() if line.startswith("CHILD pid=")][0]
        seen = {}
        for line in conflog.read_text().splitlines():
            pid, _, conf = line.partition(" ")
            seen[pid] = conf
        self.assertEqual(seen[child.split("=")[1]], "conf-shared")


PROVIDER32 = r'''
#include <stdlib.h>
typedef unsigned long U;
U C_Initialize(void *a){(void)a;return 0;}
U C_Finalize(void *a){(void)a;return 0;}
U C_GetSlotList(unsigned char t,U *s,U *n){(void)t;s[0]=1;*n=1;return 0;}
U C_OpenSession(U a,U b,void *c,void*d,U*s){(void)a;(void)b;(void)c;(void)d;*s=1;return 0;}
U C_CloseSession(U s){(void)s;return 0;}
U C_Login(U s,U u,unsigned char*p,U n){(void)s;(void)u;(void)p;(void)n;return 0;}
U C_Logout(U s){(void)s;return 0;}
U C_GenerateRandom(U s,unsigned char*b,U n){(void)s;(void)b;(void)n;return 0;}
U C_DigestInit(U s,void*m){(void)s;(void)m;return 0;}
U C_Digest(U s,unsigned char*b,U n,unsigned char*o,U*l){(void)s;(void)b;(void)n;(void)o;*l=32;return 0;}
U C_FindObjectsInit(U s,void*t,U n){(void)s;(void)t;(void)n;return 0;}
U C_FindObjects(U s,U*o,U n,U*c){(void)s;(void)o;(void)n;*c=0;return 0;}
U C_FindObjectsFinal(U s){(void)s;return 0;}
/* True cryptoki layout: the 2-byte version, then the table at pointer
 * alignment (offset 4 under -m32). A fixture that hard-codes the LP64
 * offset reads every entry shifted and never reaches READY. */
struct { unsigned char major, minor; void *p[70]; } list={.major=2,.minor=40,.p={
 [0]=C_Initialize,[1]=C_Finalize,[4]=C_GetSlotList,[12]=C_OpenSession,
 [13]=C_CloseSession,[18]=C_Login,[19]=C_Logout,[26]=C_FindObjectsInit,
 [27]=C_FindObjects,[28]=C_FindObjectsFinal,[37]=C_DigestInit,[38]=C_Digest,[64]=C_GenerateRandom}};
U C_GetFunctionList(void**out){*out=&list;return 0;}
'''


class Gated32FixtureTests(unittest.TestCase):
    """The ia32 leg builds gated.c -m32; its function-table offset must be
    width-correct or the workload segfaults before READY (no ledger)."""

    @classmethod
    def setUpClass(cls):
        cls.storage = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls.storage.name)
        probe = cls.tmp / "probe32.c"
        probe.write_text("int main(void){return 0;}\n")
        tiny = cls.tmp / "tiny32"
        build = subprocess.run(["gcc", "-m32", "-O1", "-o", str(tiny), str(probe)],
                               capture_output=True, text=True)
        runnable = (build.returncode == 0 and tiny.exists() and
                    subprocess.run([str(tiny)]).returncode == 0)
        if not runnable:
            raise unittest.SkipTest("no working gcc -m32 on this host")
        source = cls.tmp / "provider32.c"
        source.write_text(PROVIDER32)
        cls.module = cls.tmp / "provider32.so"
        subprocess.run(["gcc", "-m32", "-shared", "-fPIC", "-O1",
                        "-o", str(cls.module), str(source)], check=True)
        cls.gated = cls.tmp / "gated32"
        subprocess.run(["gcc", "-m32", "-O1", "-I", str(ROOT / "tests/fixtures"),
                        "-o", str(cls.gated),
                        str(ROOT / "tests/fixtures/public-cli/gated.c"),
                        "-ldl"], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.storage.cleanup()

    def test_gated32_reaches_ready_and_ledgers(self):
        proc = subprocess.run([str(self.gated), str(self.module),
                               "3", "0", "-"],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        targets = [json.loads(line[7:]) for line in lines
                   if line.startswith("TARGET ")]
        self.assertEqual({row["name"] for row in targets}, set(NAMES))
        ready = [line for line in lines if line.startswith("READY pid=")]
        self.assertEqual(len(ready), 1)
        ledgers = [json.loads(line[7:]) for line in lines
                   if line.startswith("LEDGER ")]
        self.assertEqual(len(ledgers), 1)
        self.assertTrue(ledgers[0]["complete"])
        for row in ledgers[0]["functions"]:
            self.assertEqual(row["attempts"], 3)
            self.assertEqual(row["successful"], 3)


PROVIDER_MT = r'''
#include <stdlib.h>
typedef unsigned long U;
typedef struct { U slotID; U state; U flags; U ulDeviceError; } INFO;
U C_Initialize(void *a){(void)a;return 0;}
U C_Finalize(void *a){(void)a;return 0;}
U C_GetSlotList(unsigned char t,U *s,U *n){(void)t;s[0]=1;*n=1;return 0;}
U C_OpenSession(U a,U b,void *c,void*d,U*s){(void)a;(void)b;(void)c;(void)d;*s=7;return 0;}
U C_CloseSession(U s){(void)s;return 0;}
U C_GetSessionInfo(U s,INFO*i){i->slotID=1;i->state=0;i->flags=6;i->ulDeviceError=(U)(s!=7);return 0;}
U C_GenerateRandom(U s,unsigned char*b,U n){(void)b;(void)n;return s==0xDEADBEEFUL?0xB3:0;}
U C_DigestInit(U s,void*m){(void)s;(void)m;return 0;}
U C_DigestUpdate(U s,unsigned char*b,U n){(void)s;(void)b;(void)n;return 0;}
U C_DigestFinal(U s,unsigned char*b,U*l){(void)s;(void)b;*l=32;return 0;}
U C_FindObjectsInit(U s,void*t,U n){(void)s;(void)t;(void)n;return 0;}
U C_FindObjects(U s,U*o,U n,U*c){(void)s;(void)o;(void)n;*c=0;return 0;}
U C_FindObjectsFinal(U s){(void)s;return 0;}
struct { unsigned char version[8]; void *p[68]; } list={.version={2,40},.p={
 [0]=C_Initialize,[1]=C_Finalize,[4]=C_GetSlotList,[12]=C_OpenSession,
 [13]=C_CloseSession,[15]=C_GetSessionInfo,[26]=C_FindObjectsInit,
 [27]=C_FindObjects,[28]=C_FindObjectsFinal,[37]=C_DigestInit,
 [39]=C_DigestUpdate,[41]=C_DigestFinal,[64]=C_GenerateRandom}};
U C_GetFunctionList(void**out){*out=&list;return 0;}
'''

PROVIDER_MT_ALWAYS_OK = PROVIDER_MT.replace(
    "return s==0xDEADBEEFUL?0xB3:0;", "return 0;")


def parse_mt_output(text):
    lines = text.splitlines()
    targets = [json.loads(line[7:]) for line in lines if line.startswith("TARGET ")]
    ready = [line for line in lines if line.startswith("READY pid=")]
    ledgers = [json.loads(line[7:]) for line in lines if line.startswith("LEDGER ")]
    scaffolds = [json.loads(line[9:]) for line in lines if line.startswith("SCAFFOLD ")]
    return targets, ready, ledgers, scaffolds


def check_mt_scaffold(testcase, scaffolds, opens_ok):
    testcase.assertEqual(len(scaffolds), 1)
    row = scaffolds[0]
    testcase.assertEqual(row["opens_ok"], opens_ok)
    testcase.assertEqual(row["closes"], opens_ok)
    testcase.assertEqual(row["finalizes"], 1)
    testcase.assertGreaterEqual(row["opens_attempted"], opens_ok)


def check_mt_ledger(testcase, ledger, pid, calls, errors):
    testcase.assertEqual(ledger["schema"], "p11scope/public-cli-ledger/v2")
    testcase.assertEqual(ledger["pid"], pid)
    testcase.assertTrue(ledger["complete"])
    testcase.assertEqual([row["name"] for row in ledger["functions"]], list(MT_NAMES))
    for i, row in enumerate(ledger["functions"]):
        want_errors = errors if i == 0 else 0
        testcase.assertEqual(row["attempts"], calls + want_errors, row["name"])
        testcase.assertEqual(row["successful"], calls, row["name"])
        testcase.assertEqual(row["rv_counts"].get("0x0000000000000000"), calls, row["name"])
        if want_errors:
            testcase.assertEqual(row["rv_counts"].get("0x00000000000000b3"), want_errors,
                                 row["name"])
        else:
            testcase.assertNotIn("0x00000000000000b3", row["rv_counts"], row["name"])


class MtFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.storage = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls.storage.name)
        for name, source in (("provider-mt.c", PROVIDER_MT),
                             ("provider-mt-ok.c", PROVIDER_MT_ALWAYS_OK)):
            (cls.tmp / name).write_text(source)
        cls.module = cls.tmp / "provider-mt.so"
        subprocess.run(["gcc", "-shared", "-fPIC", "-O0", "-o", str(cls.module),
                        str(cls.tmp / "provider-mt.c")], check=True)
        cls.ok_module = cls.tmp / "provider-mt-ok.so"
        subprocess.run(["gcc", "-shared", "-fPIC", "-O0", "-o", str(cls.ok_module),
                        str(cls.tmp / "provider-mt-ok.c")], check=True)
        flags = ["-O2", "-Wall", "-Wextra", "-Werror"]
        subprocess.run(["gcc", *flags, "-I", str(ROOT / "tests/fixtures"),
                        "-o", str(cls.tmp / "mt_mixed"),
                        str(ROOT / "tests/fixtures/public-cli/mt_mixed.c"),
                        "-ldl", "-lpthread"], check=True)
        # -I serves the shared pkcs11-types.h that the included
        # mt_mixed.c needs.
        subprocess.run(["gcc", *flags, "-I", str(ROOT / "tests/fixtures"),
                        "-o", str(cls.tmp / "mt_fork"),
                        str(ROOT / "tests/fixtures/public-cli/mt_fork.c"),
                        "-ldl", "-lpthread"], check=True)
        cls.gate = cls.tmp / "gate"
        cls.gate.touch()

    @classmethod
    def tearDownClass(cls):
        cls.storage.cleanup()

    def run_mixed(self, module, *args):
        return subprocess.run([str(self.tmp / "mt_mixed"), str(module), *args],
                              capture_output=True, text=True, timeout=60)

    def test_sessions_mode_ledgers_exact_totals(self):
        proc = self.run_mixed(self.module, "8", "50", str(self.gate), "sessions", "3")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        targets, ready, ledgers, scaffolds = parse_mt_output(proc.stdout)
        self.assertEqual({row["name"] for row in targets}, set(MT_NAMES))
        self.assertEqual(len(ready), 1)
        self.assertEqual(len(ledgers), 1)
        check_mt_ledger(self, ledgers[0], int(ready[0].split("=")[1]), 8 * 50, 8 * 3)
        check_mt_scaffold(self, scaffolds, 8)

    def test_shared_mode_ledgers_exact_totals(self):
        proc = self.run_mixed(self.module, "8", "50", str(self.gate), "shared", "0")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, ready, ledgers, scaffolds = parse_mt_output(proc.stdout)
        self.assertEqual(len(ledgers), 1)
        check_mt_ledger(self, ledgers[0], int(ready[0].split("=")[1]), 8 * 50, 0)
        check_mt_scaffold(self, scaffolds, 1)

    def test_churn_mode_ledgers_exact_totals(self):
        proc = self.run_mixed(self.module, "8", "50", str(self.gate), "churn", "2")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, ready, ledgers, scaffolds = parse_mt_output(proc.stdout)
        self.assertEqual(len(ledgers), 1)
        check_mt_ledger(self, ledgers[0], int(ready[0].split("=")[1]), 8 * 50, 8 * 2)
        check_mt_scaffold(self, scaffolds, 16)

    def test_churn_rejects_odd_iterations(self):
        proc = self.run_mixed(self.module, "8", "51", str(self.gate), "churn", "0")
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("LEDGER ", proc.stdout)

    def test_churn_rejects_odd_errors(self):
        proc = self.run_mixed(self.module, "8", "50", str(self.gate), "churn", "1")
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("LEDGER ", proc.stdout)

    def test_error_probe_that_succeeds_fails_loud(self):
        # The always-OK provider breaks the error script: no LEDGER may print.
        proc = self.run_mixed(self.ok_module, "4", "10", str(self.gate), "sessions", "2")
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("LEDGER ", proc.stdout)

    def test_hold_waits_for_sigterm_after_ledger(self):
        env = dict(os.environ, MT_MIXED_HOLD="1")
        proc = subprocess.Popen([str(self.tmp / "mt_mixed"), str(self.module),
                                 "4", "10", str(self.gate), "sessions", "0"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)
        try:
            stdout, _ = proc.communicate(timeout=3)
            self.fail("held workload exited without a signal: rc=%d" % proc.returncode)
        except subprocess.TimeoutExpired:
            pass
        self.assertIsNone(proc.poll(), "held workload exited without a signal")
        proc.terminate()
        stdout, _ = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, ready, ledgers, scaffolds = parse_mt_output(stdout)
        self.assertEqual(len(ledgers), 1)
        check_mt_ledger(self, ledgers[0], int(ready[0].split("=")[1]), 4 * 10, 0)
        check_mt_scaffold(self, scaffolds, 4)

    def test_fork_hold_keeps_children_alive_for_passes(self):
        env = dict(os.environ, MT_MIXED_HOLD="1")
        proc = subprocess.Popen([str(self.tmp / "mt_fork"), str(self.module),
                                 "2", "4", "25", str(self.gate), "2"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)
        try:
            time.sleep(2)
            self.assertIsNone(proc.poll(), "held fork parent exited without a signal")
            kids = set()
            for task in Path("/proc/%d/task" % proc.pid).iterdir():
                kids.update((task / "children").read_text().split())
            self.assertEqual(len(kids), 2, "held children are not both alive")
            proc.terminate()
            stdout, _ = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, ready, ledgers, scaffolds = parse_mt_output(stdout)
        self.assertEqual(len(ledgers), 1)
        check_mt_ledger(self, ledgers[0], int(ready[0].split("=")[1]), 2 * 4 * 25, 2 * 4 * 2)
        check_mt_scaffold(self, scaffolds, 2 * 4)

    def test_fork_merges_multiprocess_totals(self):
        proc = subprocess.run([str(self.tmp / "mt_fork"), str(self.module),
                               "2", "4", "25", str(self.gate), "2"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        targets, ready, ledgers, scaffolds = parse_mt_output(proc.stdout)
        self.assertEqual({row["name"] for row in targets}, set(MT_NAMES))
        self.assertEqual(len(ready), 1)
        self.assertEqual(len(ledgers), 1)
        children = [line for line in proc.stdout.splitlines() if line.startswith("CHILD pid=")]
        self.assertEqual(len(children), 2)
        check_mt_ledger(self, ledgers[0], int(ready[0].split("=")[1]), 2 * 4 * 25, 2 * 4 * 2)
        check_mt_scaffold(self, scaffolds, 2 * 4)

    def fork_children(self, pid):
        kids = set()
        for task in Path("/proc/%d/task" % pid).iterdir():
            kids.update((task / "children").read_text().split())
        return kids

    def await_ledger(self, proc, timeout=30):
        """Drain stdout until LEDGER arrives; the barrier tests must see
        the ledger while every worker is still alive. Raw fd reads
        (never the buffered file object, which communicate owns)."""
        out = b""
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ)
        end = time.time() + timeout
        while b"LEDGER " not in out and proc.poll() is None:
            if time.time() >= end:
                break
            for key, _ in sel.select(timeout=0.1):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if chunk:
                    out += chunk
                else:
                    break
        sel.close()
        return out.decode()

    def test_fork_barrier_holds_workers_until_release(self):
        # MT_FORK_BARRIER=<fifo>: after LEDGER every worker blocks
        # reading the harness-held fifo to EOF, so no worker exits
        # inside the capture window; closing the writer releases them
        # to a clean reap with exact totals.
        fifo = self.tmp / "barrier-hold"
        os.mkfifo(fifo)
        writer = os.open(fifo, os.O_RDWR)
        env = dict(os.environ, MT_FORK_BARRIER=str(fifo))
        proc = subprocess.Popen([str(self.tmp / "mt_fork"), str(self.module),
                                 "4", "8", "25", str(self.gate), "0"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)
        try:
            head = self.await_ledger(proc)
            self.assertIn("LEDGER ", head, "no ledger before release")
            self.assertIsNone(proc.poll(), "barrier parent exited before release")
            self.assertEqual(len(self.fork_children(proc.pid)), 4,
                             "barrier workers are not all alive: %s" % head)
            os.close(writer)
            writer = None
            stdout, _ = proc.communicate(timeout=10)
        finally:
            if writer is not None:
                os.close(writer)
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, ready, ledgers, scaffolds = parse_mt_output(head + stdout)
        self.assertEqual(len(ledgers), 1)
        check_mt_ledger(self, ledgers[0], int(ready[0].split("=")[1]), 4 * 8 * 25, 0)
        check_mt_scaffold(self, scaffolds, 4 * 8)

    def test_fork_barrier_early_exit_fails_loud(self):
        # Killing test: a worker dying before the barrier release is
        # an early exit, and the parent must refuse to reap it clean:
        # LEDGER is already printed (the failure is post-ledger, in
        # the barrier window) and the exit is nonzero, so the harness
        # records workload_exit=1 and the strict oracle refuses.
        fifo = self.tmp / "barrier-early"
        os.mkfifo(fifo)
        writer = os.open(fifo, os.O_RDWR)
        env = dict(os.environ, MT_FORK_BARRIER=str(fifo))
        proc = subprocess.Popen([str(self.tmp / "mt_fork"), str(self.module),
                                 "4", "8", "25", str(self.gate), "0"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)
        try:
            head = self.await_ledger(proc)
            self.assertIn("LEDGER ", head, "no ledger before the early exit")
            kids = sorted(self.fork_children(proc.pid))
            self.assertEqual(len(kids), 4, "workers did not reach the barrier")
            os.kill(int(kids[0]), signal.SIGTERM)
            os.close(writer)
            writer = None
            stdout, _ = proc.communicate(timeout=10)
        finally:
            if writer is not None:
                os.close(writer)
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=10)
        self.assertIn("LEDGER ", head + stdout)
        self.assertNotEqual(proc.returncode, 0,
                            "early worker exit reaped as clean")

    def test_fork_barrier_clean_looking_early_exit_fails_loud(self):
        # The parent must not trust exit status alone: child zero
        # reports counts and exits 0 before the release, and the
        # pre-release reap still fails loud with LEDGER printed.
        fifo = self.tmp / "barrier-sabotage"
        os.mkfifo(fifo)
        writer = os.open(fifo, os.O_RDWR)
        env = dict(os.environ, MT_FORK_BARRIER=str(fifo),
                   MT_FORK_SABOTAGE_SKIP_BARRIER="1")
        proc = subprocess.Popen([str(self.tmp / "mt_fork"), str(self.module),
                                 "4", "8", "25", str(self.gate), "0"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)
        try:
            head = self.await_ledger(proc)
            self.assertIn("LEDGER ", head, "no ledger before the early exit")
            stdout, _ = proc.communicate(timeout=10)
        finally:
            os.close(writer)
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=10)
        self.assertIn("LEDGER ", head + stdout)
        self.assertNotEqual(proc.returncode, 0,
                            "clean-looking early exit reaped as clean")

    def test_fork_barrier_regular_file_fails_loud(self):
        # A regular file reads EOF at once and would silently skip
        # the hold, so the barrier refuses anything but a fifo: no
        # LEDGER, nonzero exit.
        plain = self.tmp / "barrier-plain"
        plain.write_text("")
        env = dict(os.environ, MT_FORK_BARRIER=str(plain))
        proc = subprocess.run([str(self.tmp / "mt_fork"), str(self.module),
                               "4", "8", "25", str(self.gate), "0"],
                              capture_output=True, text=True, timeout=60, env=env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("LEDGER ", proc.stdout)

    def test_fork_barrier_missing_path_fails_loud(self):
        # No barrier path at all: the opens fail and the fixture
        # exits nonzero with no LEDGER, never silently unheld.
        env = dict(os.environ,
                   MT_FORK_BARRIER=str(self.tmp / "barrier-absent"))
        proc = subprocess.run([str(self.tmp / "mt_fork"), str(self.module),
                               "4", "8", "25", str(self.gate), "0"],
                              capture_output=True, text=True, timeout=60, env=env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("LEDGER ", proc.stdout)

    def proc_wchan(self, pid):
        return Path("/proc/%d/wchan" % pid).read_text().strip()

    def proc_vsize(self, pid):
        # Virtual size in bytes (load-invariant map accounting; the
        # synthetic provider's calls are too cheap to separate CPU).
        parts = Path("/proc/%d/stat" % pid).read_text().rsplit(") ", 1)[1].split()
        return int(parts[20])

    def test_fork_barrier_opens_precede_counts(self):
        # Placement twin (W2): every barrier open completes before
        # the gate, so no opener can arrive after the release. Spawn
        # with no writer held: all five processes must converge to
        # the fifo-open block (wchan) with no READY, no LEDGER, and
        # child maps identical to the parent (nobody ran: running
        # spawns worker threads whose stacks add megabytes). Then
        # open the writer and the run completes exactly. Moving a
        # child open after its counts leaves the children runnable
        # pre-writer (thread stacks reserved) and fails here.
        fifo = self.tmp / "barrier-placement"
        os.mkfifo(fifo)
        env = dict(os.environ, MT_FORK_BARRIER=str(fifo))
        proc = subprocess.Popen([str(self.tmp / "mt_fork"), str(self.module),
                                 "4", "8", "25", str(self.gate), "0"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)
        writer = None
        try:
            end = time.time() + 10
            kids = set()
            while time.time() < end:
                if proc.poll() is not None:
                    break
                try:
                    kids = self.fork_children(proc.pid)
                except FileNotFoundError:
                    break
                if len(kids) == 4 and self.proc_wchan(proc.pid) == "wait_for_partner" \
                        and all(self.proc_wchan(int(k)) == "wait_for_partner" for k in kids):
                    break
                time.sleep(0.05)
            self.assertIsNone(proc.poll(), "fixture exited with no writer held")
            self.assertEqual(len(kids), 4, "workers did not all reach the open block")
            for pid in [proc.pid] + sorted(int(k) for k in kids):
                self.assertEqual(self.proc_wchan(pid), "wait_for_partner",
                                 "pid %d is not blocked in the barrier open" % pid)
            parent_vsize = self.proc_vsize(proc.pid)
            for kid in sorted(kids):
                self.assertLessEqual(self.proc_vsize(int(kid)), parent_vsize + 1048576,
                                     "child %s ran before opening" % kid)
            sel = selectors.DefaultSelector()
            sel.register(proc.stdout, selectors.EVENT_READ)
            head = b""
            for key, _ in sel.select(timeout=0.2):
                head += os.read(key.fileobj.fileno(), 65536)
            sel.close()
            text = head.decode()
            self.assertNotIn("READY ", text, "READY printed before any writer: %r" % text)
            self.assertNotIn("LEDGER ", text, "LEDGER printed before any writer: %r" % text)
            writer = os.open(fifo, os.O_RDWR)
            rest = self.await_ledger(proc)
            self.assertIn("LEDGER ", rest, "no ledger after the writer opened")
            os.close(writer)
            writer = None
            stdout, _ = proc.communicate(timeout=10)
        finally:
            if writer is not None:
                os.close(writer)
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, ready, ledgers, scaffolds = parse_mt_output(text + rest + stdout)
        self.assertEqual(len(ledgers), 1)
        check_mt_ledger(self, ledgers[0], int(ready[0].split("=")[1]), 4 * 8 * 25, 0)
        check_mt_scaffold(self, scaffolds, 4 * 8)


class MtOracleTests(unittest.TestCase):
    """Multi-threaded same-provider exact cells: every count, error and
    return-value assertion has a healthy twin and a failing twin."""

    def run_case_mt(self, mutate=None, *, cell, want=0, calls=24, errors=0,
                    report_text=None, allow_pid_descendant_gaps=False):
        metrics = cell in {"mt-metrics", "counter-latency-mt"}
        scope = "system" if cell == "mt-system" else "pid"
        report, ledger, receipt = inputs_mt(metrics=metrics, scope=scope, calls=calls,
                                            errors=errors if cell == "mt-errors" else 0,
                                            cell=cell)
        if cell == "counter-latency-mt":
            report["evidence"]["counter_collection"] = {
                "mode": "latency", "generation": 1,
                "read_window": {"started_ns": 100, "finished_ns": 200},
                "status": "fresh", "health": {"saturated": False, "contended": False},
                "discontinuity": False, "failure": None}
            for row in report["functions"]:
                row["latency_ns"] = {"approximate": True, "p50": 50, "p95": 90, "p99": 95,
                                     "total": 1000, "max": 100}
        if mutate:
            mutate(report, ledger, receipt)
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            paths = {}
            for key, value in (("report", report), ("receipt", receipt)):
                paths[key] = tmp / key
                text = json.dumps(value)
                if report_text is not None and key == "report":
                    text = report_text
                paths[key].write_text(text)
            paths["ledger"] = tmp / "ledger"
            paths["ledger"].write_text("\n".join(ledger) + "\n")
            args = [sys.executable, "-I", str(ORACLE),
                    "--cell", cell, *sum((["--" + key, str(path)]
                                         for key, path in paths.items()), [])]
            if allow_pid_descendant_gaps:
                args.append("--allow-pid-descendant-gaps")
            proc = subprocess.run(args, capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, want, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["cell"], cell)
        self.assertEqual(result["pass"], want == 0)
        return result

    def test_mt_metrics_exact_passes(self):
        self.run_case_mt(cell="mt-metrics")

    def test_mt_errors_exact_passes(self):
        self.run_case_mt(cell="mt-errors", errors=3)

    def test_mt_shared_exact_passes(self):
        self.run_case_mt(cell="mt-shared")

    def test_mt_churn_exact_passes(self):
        self.run_case_mt(cell="mt-churn")

    def test_mt_system_exact_passes(self):
        # The merged multi-process ledger is exact on its own terms; the
        # single-workload 500-per-target system rule does not apply.
        self.run_case_mt(cell="mt-system", calls=40)

    def test_counter_latency_mt_exact_passes(self):
        self.run_case_mt(cell="counter-latency-mt")

    def test_mt_ledger_plus_one_fails(self):
        # A coherent fixture ledger claiming one call more than the observer
        # saw must fail on the observer-vs-ledger comparison, not on ledger
        # self-consistency.
        def mutate(d, l, r):
            mutate_mt_ledger(l, 2, attempts=25, successful=25,
                             rv_counts={mt_rv_key(0): 25})
        result = self.run_case_mt(mutate, cell="mt-shared", want=1)
        self.assertIn("owned target count differs from independent ledger",
                      result["detail"])

    def test_mt_report_overcount_fails(self):
        self.run_case_mt(lambda d, l, r: d["functions"][5].update(calls=25),
                         cell="mt-shared", want=1)

    def test_mt_report_undercount_fails(self):
        self.run_case_mt(lambda d, l, r: d["functions"][5].update(calls=23),
                         cell="mt-metrics", want=1)

    def test_mt_hidden_error_fails(self):
        # The ledger proves 3 failed calls; an observer row claiming zero
        # errors with a clean return map contradicts it.
        def mutate(d, l, r):
            d["functions"][0].update(errors=0, rv_counts={mt_rv_key(0): 24})
        result = self.run_case_mt(mutate, cell="mt-errors", errors=3, want=1)
        self.assertIn("owned target error count differs from independent ledger",
                      result["detail"])

    def test_mt_rv_drift_fails(self):
        # Same totals, but one return moved between codes: the map must match exactly.
        def mutate(d, l, r):
            d["functions"][0]["rv_counts"] = {mt_rv_key(0): 22, mt_rv_key(MT_BOGUS_RV): 2}
        result = self.run_case_mt(mutate, cell="mt-errors", errors=3, want=1)
        self.assertIn("owned target return map differs from independent ledger",
                      result["detail"])

    def test_mt_missing_rv_counts_fails_closed(self):
        self.run_case_mt(lambda d, l, r: d["functions"][1].pop("rv_counts"),
                         cell="mt-shared", want=1)

    def test_mt_unexpected_error_fails(self):
        self.run_case_mt(lambda d, l, r: d["functions"][4].update(errors=1),
                         cell="mt-churn", want=1)

    def test_mt_v1_ledger_without_rv_proof_fails(self):
        # MT cells require ledger v2: per-function return maps, not bare totals.
        def mutate(d, l, r):
            pos = next(i for i, line in enumerate(l) if line.startswith("LEDGER "))
            payload = json.loads(l[pos][len("LEDGER "):])
            payload["schema"] = "p11scope/public-cli-ledger/v1"
            for row in payload["functions"]:
                row.pop("rv_counts", None)
            l[pos] = "LEDGER " + json.dumps(payload)
        self.run_case_mt(mutate, cell="mt-shared", want=1)

    def test_mt_ledger_rv_sum_mismatch_fails(self):
        def mutate(d, l, r):
            mutate_mt_ledger(l, 0, rv_counts={mt_rv_key(0): 20})
        self.run_case_mt(mutate, cell="mt-shared", want=1)

    def test_mt_trace_loss_identity_passes_as_smoke(self):
        text = trace_stream_mt(calls_per_function=3)
        report, ledger, _ = inputs_mt(scope="pid", calls=3, cell="mt-trace")
        line = next(item for item in ledger if item.startswith("LEDGER "))
        payload = json.loads(line[len("LEDGER "):])
        self.assertEqual(payload["functions"][0]["attempts"], 3)
        self.run_case_mt(cell="mt-trace", want=2, calls=3, report_text=text)

    def test_mt_trace_wrong_line_count_fails(self):
        text = trace_stream_mt(calls_per_function=2)
        self.run_case_mt(cell="mt-trace", want=1, calls=3, report_text=text)

    def test_mt_trace_malformed_stream_fails(self):
        self.run_case_mt(cell="mt-trace", want=1, report_text="CALL -> done\n" * 42)

    def test_mt_system_runner_noise_disclosed(self):
        def mutate(d, l, r):
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap",
                                 pid_descendant_gaps=2)
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=0,
                                  allow_pid_descendant_gaps=True)
        self.assertIn("disclosed runner noise", result["detail"])

    def test_mt_system_runner_noise_strict_fails(self):
        def mutate(d, l, r):
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap",
                                 pid_descendant_gaps=2)
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
        self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)

    def test_mt_system_missing_children_fails(self):
        # A self-consistent merged LEDGER with no CHILD lines proves no
        # multi-process shape: PROCS=1 (or silent children) must not pass.
        result = self.run_case_mt(lambda d, l, r: drop_mt_lines(l, "CHILD "),
                                  cell="mt-system", calls=40, want=1)
        self.assertIn("did not report 4 distinct children", result["detail"])

    def test_mt_system_duplicate_child_fails(self):
        def mutate(d, l, r):
            drop_mt_lines(l, "CHILD ")
            pos = next(i for i, line in enumerate(l) if line.startswith("READY "))
            l[pos:pos] = ["CHILD pid=124", "CHILD pid=124",
                      "CHILD pid=125", "CHILD pid=126"]
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("did not report 4 distinct children", result["detail"])

    def test_mt_system_child_matching_ready_fails(self):
        def mutate(d, l, r):
            drop_mt_lines(l, "CHILD ")
            pos = next(i for i, line in enumerate(l) if line.startswith("READY "))
            l[pos:pos] = ["CHILD pid=123", "CHILD pid=125",
                      "CHILD pid=126", "CHILD pid=127"]
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("did not report 4 distinct children", result["detail"])

    def test_mt_errors_zero_errors_fails(self):
        # The error-probe cell with a clean ledger ran no failing probes:
        # ERRORS=0 must not pass as mt-errors.
        result = self.run_case_mt(cell="mt-errors", errors=0, want=1)
        self.assertIn("no failed C_GenerateRandom probes", result["detail"])

    def test_mt_shared_sessions_scaffold_fails(self):
        # mt-shared runs 32 threads on one shared session; a sessions-mode
        # scaffold (8 opens) with identical per-function totals is the
        # wrong scenario and must not pass.
        result = self.run_case_mt(lambda d, l, r: mutate_mt_scaffold(l, opens_ok=8, closes=8,
                                                                    opens_attempted=8),
                                  cell="mt-shared", want=1)
        self.assertIn("scaffolding diverges from the declared cell", result["detail"])

    def test_mt_churn_single_generation_scaffold_fails(self):
        # mt-churn runs two 32-thread generations (64 opens); a single
        # generation (32 opens) never churned and must not pass.
        result = self.run_case_mt(lambda d, l, r: mutate_mt_scaffold(l, opens_ok=32, closes=32,
                                                                    opens_attempted=32),
                                  cell="mt-churn", want=1)
        self.assertIn("scaffolding diverges from the declared cell", result["detail"])

    def test_mt_missing_scaffold_fails(self):
        # Without the SCAFFOLD record the session mode is unpinned: a
        # totals-only ledger must not pass any MT cell.
        result = self.run_case_mt(lambda d, l, r: drop_mt_lines(l, "SCAFFOLD "),
                                  cell="mt-shared", want=1)
        self.assertIn("SCAFFOLD", result["detail"])


class MtSystemSkipFamilyTests(unittest.TestCase):
    """Ruling U1 (controller): mt-system discloses the named discovery-skip
    pair plus pid_descendant_gaps the same way CI-GAP-1 discloses runner
    noise. Each named cause may be present or absent with its count
    printed; every owned count stays exact and any other cause fails.
    The 2026-11-09 ambient-gap ruling additionally qualifies the exact
    pair strict on every system-scope cell (see SystemAmbientGapTests)."""
    run_case_mt = MtOracleTests.run_case_mt

    NAMED_SKIP = {"name": "discovery subject", "reason": "discovery unavailable"}

    def disclose(self, report, *, gaps, skips):
        report["evidence"].update(
            completeness="PARTIAL", verdict_detail="concrete_gap",
            pid_descendant_gaps=gaps,
            skipped=[dict(self.NAMED_SKIP) for _ in range(skips)])
        causes = []
        if skips:
            causes.append("skipped")
        if gaps:
            causes.append("pid_descendant_gaps")
        report["evidence"]["gap_classes"]["observation"] = {
            "status": "lossy", "causes": causes}

    def test_named_skip_family_with_gaps_passes_when_allowed(self):
        # The ruled shape: descendant generations plus one named
        # discovery skip, owned counts exact.
        def mutate(d, l, r):
            self.disclose(d, gaps=41, skips=1)
        result = self.run_case_mt(mutate, cell="mt-system", calls=40,
                                  allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")
        self.assertIn("pid_descendant_gaps=41", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_named_skip_only_passes_when_allowed(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=2)
        result = self.run_case_mt(mutate, cell="mt-system", calls=40,
                                  allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")
        self.assertIn("pid_descendant_gaps=0", result["detail"])
        self.assertIn("discovery_skips=2", result["detail"])

    def test_skip_family_count_drift_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
            d["functions"][5].update(calls=41)
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1,
                                  allow_pid_descendant_gaps=True)
        self.assertIn("owned target count differs from independent ledger",
                      result["detail"])

    def test_skip_family_unknown_cause_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"]["causes"].append(
                "multi_rebuild_gaps")
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1,
                                  allow_pid_descendant_gaps=True)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_skip_family_wrong_reason_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=0)
            d["evidence"]["skipped"] = [{
                "name": "discovery subject",
                "reason": "function table unavailable in file-backed data"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1,
                                  allow_pid_descendant_gaps=True)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_skip_family_entry_loss_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=0)
            d["evidence"]["skipped"] = [{
                "name": "C_Digest", "reason": "function entry unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1,
                                  allow_pid_descendant_gaps=True)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_skip_family_event_loss_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
            d["evidence"]["event_loss"] = 1
            d["evidence"]["gap_classes"]["observation"]["causes"] = [
                "skipped", "event_loss", "pid_descendant_gaps"]
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1,
                                  allow_pid_descendant_gaps=True)
        self.assertIn("loss or unknown event_loss", result["detail"])

    def test_skip_family_task_uprobe_link_loss_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
            d["evidence"]["task_uprobe_link_losses"] = 1
            d["evidence"]["gap_classes"]["observation"]["causes"] = [
                "skipped", "task_uprobe_link_losses", "pid_descendant_gaps"]
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1,
                                  allow_pid_descendant_gaps=True)
        self.assertIn("loss or unknown task_uprobe_link_losses", result["detail"])

    def test_skip_family_strict_honest_gap_passes(self):
        # Controller ruling 2026-11-09 07:50 (supersedes the U1
        # strict pin): the exact named family qualifies strict on
        # system-scope cells as an honest ambient-generation gap.
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
        result = self.run_case_mt(mutate, cell="mt-system", calls=40)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("honest ambient gap", result["detail"])
        self.assertIn("pid_descendant_gaps=2", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])


class SystemAmbientGapTests(unittest.TestCase):
    """Controller ruling 2026-11-09 07:50: every system-scope cell
    qualifies the honest ambient-generation gap -- exactly causes
    ["skipped", "pid_descendant_gaps"] with every skip the named
    redacted discovery pair -- when, and only when, every
    owned-provider count is exact, owned loss is zero and no other
    gap class is present. Anything else still fails."""
    run_case_mt = MtOracleTests.run_case_mt
    run_case = BreadthTests.run_case

    NAMED_SKIP = {"name": "discovery subject", "reason": "discovery unavailable"}

    def disclose(self, report, *, gaps, skips):
        report["evidence"].update(
            completeness="PARTIAL", verdict_detail="concrete_gap",
            pid_descendant_gaps=gaps,
            skipped=[dict(self.NAMED_SKIP) for _ in range(skips)])
        causes = []
        if skips:
            causes.append("skipped")
        if gaps:
            causes.append("pid_descendant_gaps")
        report["evidence"]["gap_classes"]["observation"] = {
            "status": "lossy", "causes": causes}

    def test_healthy_exact_keeps_plain_qualification(self):
        # The new gate must not hijack exact shapes: a clean
        # system-scope capture keeps the plain qualification.
        result = self.run_case_mt(cell="mt-system", calls=40)
        self.assertEqual(result["qualification"], "owned-provider-counts")

    def test_system_cell_honest_gap_passes_strict(self):
        # "Any other --system cell that hits the same family": the
        # single-workload system cell qualifies strict too.
        def mutate(d, l, r):
            self.disclose(d, gaps=41, skips=1)
        result = self.run_case(mutate, cell="system")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("honest ambient gap", result["detail"])
        self.assertIn("pid_descendant_gaps=41", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_extra_gap_class_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"]["causes"].append(
                "multi_rebuild_gaps")
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_inexact_owned_count_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
            d["functions"][5].update(calls=41)
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("owned target count differs from independent ledger",
                      result["detail"])

    def test_owned_loss_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
            d["evidence"]["event_loss"] = 1
            d["evidence"]["gap_classes"]["observation"]["causes"] = [
                "skipped", "event_loss", "pid_descendant_gaps"]
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("loss or unknown event_loss", result["detail"])

    def test_wrong_skip_name_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=0)
            d["evidence"]["skipped"] = [{
                "name": "C_Digest", "reason": "function entry unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_skip_extra_key_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=0)
            d["evidence"]["skipped"] = [dict(self.NAMED_SKIP, extra=1)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_quiet_lone_skip_passes_strict_mt_system(self):
        # Round-2 ruling 2026-11-09 (supersedes the round-1 lone-skip
        # pin): every vng guest leg is quiet (pid_descendant_gaps=0),
        # so mt-system deterministically carries the lone named
        # discovery skip on all five guest kernels with zero loss and
        # exact owned counts. The quiet half qualifies strict on
        # mt-system only, with both counts printed.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
        result = self.run_case_mt(mutate, cell="mt-system", calls=40)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("honest ambient gap", result["detail"])
        self.assertIn("pid_descendant_gaps=0", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_quiet_two_skips_fail(self):
        # Exactly one named skip: a second one is an unobserved shape.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=2)
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_quiet_nonzero_gaps_fail(self):
        # The quiet half pins gaps at zero; a nonzero count under a
        # lone-skipped claim is inconsistent and stays a failure.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
            d["evidence"]["pid_descendant_gaps"] = 3
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_quiet_wrong_skip_name_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=0)
            d["evidence"]["skipped"] = [{
                "name": "C_Digest", "reason": "function entry unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_quiet_inexact_owned_count_fails(self):
        # The exact-count check is never weakened on the quiet path.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
            d["functions"][5].update(calls=41)
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("owned target count differs from independent ledger",
                      result["detail"])

    def test_quiet_owned_loss_fails(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
            d["evidence"]["event_loss"] = 1
            d["evidence"]["gap_classes"]["observation"]["causes"] = [
                "skipped", "event_loss"]
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("loss or unknown event_loss", result["detail"])

    def test_quiet_lone_skip_passes_strict_system_cell(self):
        # Ambient-skip lane 2026-11-10 (supersedes the mt-system-only
        # pin): quiet vng guests show the lone named discovery skip
        # on every system-scope cell (tick-quantum deferral, no exit,
        # zero loss, exact owned counts), so the quiet half qualifies
        # strict scope-wide, with both counts printed.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
        result = self.run_case(mutate, cell="system")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("honest ambient gap", result["detail"])
        self.assertIn("pid_descendant_gaps=0", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_quiet_lone_skip_passes_relaxed_system_cell(self):
        # Ambient-skip r2 (review finding 1): relaxed must not be
        # stricter than strict -- the quiet lone named skip that
        # passes strict on `system` also passes with
        # --allow-pid-descendant-gaps, keeping the runner-noise
        # qualification (ambient is False under relaxed).
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
        result = self.run_case(mutate, cell="system",
                               allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")
        self.assertIn("disclosed runner noise", result["detail"])
        self.assertIn("pid_descendant_gaps=0", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_quiet_lone_skip_fails_on_pid_cell(self):
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
        result = self.run_case_mt(mutate, cell="mt-shared", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_quiet_lone_skip_passes_strict_select_endpoint_system(self):
        # Ambient-skip lane 2026-11-10: the quiet 6.18 vng leg shows
        # the lone named skip on select-endpoint-system (tick-quantum
        # deferral, zero loss, exact owned counts).
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
        result = self.run_case(mutate, cell="select-endpoint-system")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("honest ambient gap", result["detail"])
        self.assertIn("pid_descendant_gaps=0", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_quiet_lone_skip_passes_strict_counter_counts_system(self):
        # Ambient-skip lane 2026-11-10: the loaded 6.12 vng leg shows
        # the same lone named skip on counter-counts-system.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
        result = self.run_case(mutate, cell="counter-counts-system")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("honest ambient gap", result["detail"])
        self.assertIn("pid_descendant_gaps=0", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_exit_ambient_with_deferral_mix_fails_strict_counter_counts_system(self):
        # Exit-ambient lane 2026-11-21 (v0.8.0 flakes), narrowed: the
        # real CI cell counter-counts-system must reject a generic
        # companion beside named exits (lossy [skipped], exact owned
        # counts, no gaps key in metrics evidence). Strict system
        # scope keeps the mixed shape red at the gap gate. Shape
        # mirrors the local 3-exit+2-generic reproduction.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "process exited mid-flight"},
                {"name": "discovery subject", "reason": "process exited mid-flight"},
                {"name": "discovery subject", "reason": "process exited mid-flight"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_exit_only_fails_strict_counter_counts_system(self):
        # The real CI metrics cell rejects the ambiguous all-exit
        # list too: exit rows carry no exit proof, so the shape stays
        # red at the gap gate with exact owned counts and zero loss.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [dict(exit_row), dict(exit_row),
                                        dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_quiet_lone_skip_fails_strict_metrics_cgroup(self):
        # KI-38 pin (assertion change): the quiet lone skip no
        # longer qualifies on metrics-cgroup. The cell accepts ONLY
        # the fork arm (gaps == admitted == 1, one CHILD line); the
        # ambient arms no longer pass it.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_quiet_cgroup_wrong_skip_reason_fails(self):
        # Reject twin: only the exact named pair qualifies on cgroup
        # scope; any other reason still fails.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=0)
            d["evidence"]["skipped"] = [{
                "name": "C_Digest", "reason": "function entry unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_quiet_cgroup_second_cause_fails(self):
        # Reject twin: a second observation cause beside the lone
        # skip stays a failure on cgroup scope.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"]["causes"].append(
                "multi_rebuild_gaps")
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_quiet_cgroup_owned_loss_fails(self):
        # Reject twin: owned loss beside the lone skip stays a
        # failure on cgroup scope.
        def mutate(d, l, r):
            self.disclose(d, gaps=0, skips=1)
            d["evidence"]["event_loss"] = 1
            d["evidence"]["gap_classes"]["observation"]["causes"] = [
                "skipped", "event_loss"]
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn("loss or unknown event_loss", result["detail"])

    def test_provider_linked_hints_fail(self):
        # A gap subject that links the watched provider is not ambient noise.
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
            d["evidence"]["gap_exe_hints"] = {"links_provider": 1}
        result = self.run_case_mt(mutate, cell="mt-system", calls=40, want=1)
        self.assertIn("links the watched provider", result["detail"])

    def test_pid_scope_family_still_fails(self):
        # The qualifier is system-scope only: a pid cell showing the
        # same pair stays a failure.
        def mutate(d, l, r):
            self.disclose(d, gaps=2, skips=1)
        result = self.run_case_mt(mutate, cell="mt-shared", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])


class PartialExactStrictSystemMetricsTests(unittest.TestCase):
    """Fix4: the strict system-scope metrics-lane cells assert only
    what is provable for the row-only single-gap shape (gaps == 1,
    the single finite row, causes exactly ["skipped",
    "pid_descendant_gaps"], zero loss, exact counts): the run reads
    PARTIAL (never COMPLETE), the gap carries the typed row, and no
    gap is admitted. Never ambient. Two gaps, any further cause, a
    missing or mistyped row, a non-PARTIAL verdict, inexact counts,
    an admitted member, or a provider-linked subject still fails;
    metrics-cgroup stays out (admitted workload member, owned by
    the cgroup lane with its own proof)."""
    run_case = BreadthTests.run_case

    ROW = dict(_ORACLE_MOD["METRICS_SHORT_LIVED_SKIP"])
    QUAL = "owned-provider-counts-with-partial-verdict"

    def disclose_partial(self, report):
        report["evidence"].update(
            completeness="PARTIAL", verdict_detail="concrete_gap",
            pid_descendant_gaps=1,
            skipped=[dict(self.ROW)])
        report["evidence"]["gap_classes"]["observation"] = {
            "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}

    def test_counter_counts_system_partial_row_passes(self):
        def mutate(d, l, r):
            self.disclose_partial(d)
        result = self.run_case(mutate, cell="counter-counts-system")
        self.assertEqual(result["qualification"], self.QUAL)
        self.assertIn("disclosed PARTIAL gap", result["detail"])
        self.assertIn("pid_descendant_gaps=1", result["detail"])
        self.assertIn("pid_descendant_gaps_admitted=0", result["detail"])
        self.assertNotIn("ambient", result["qualification"] + result["detail"])

    def test_counter_timestamps_system_partial_row_passes(self):
        def mutate(d, l, r):
            self.disclose_partial(d)
        result = self.run_case(mutate, cell="counter-timestamps-system")
        self.assertEqual(result["qualification"], self.QUAL)
        self.assertIn("disclosed PARTIAL gap", result["detail"])

    def test_counter_latency_system_partial_row_passes(self):
        def mutate(d, l, r):
            self.disclose_partial(d)
        result = self.run_case(mutate, cell="counter-latency-system")
        self.assertEqual(result["qualification"], self.QUAL)
        self.assertIn("disclosed PARTIAL gap", result["detail"])

    def test_select_endpoint_system_partial_row_passes(self):
        def mutate(d, l, r):
            self.disclose_partial(d)
        result = self.run_case(mutate, cell="select-endpoint-system")
        self.assertEqual(result["qualification"], self.QUAL)
        self.assertIn("disclosed PARTIAL gap", result["detail"])

    def test_select_endpoint_system_partial_row_passes_with_66_flag(self):
        # The 6.6 branch carries the arm too: the flagged select
        # cell asserts the same provable shape.
        def mutate(d, l, r):
            self.disclose_partial(d)
        result = self.run_case(mutate, cell="select-endpoint-system",
                               allow_66_discovery_gap=True)
        self.assertEqual(result["qualification"], self.QUAL)
        self.assertIn("disclosed PARTIAL gap", result["detail"])

    def test_counter_system_two_gaps_fail(self):
        # The ceiling stays exactly one: two gaps with the row fail.
        def mutate(d, l, r):
            self.disclose_partial(d)
            d["evidence"]["pid_descendant_gaps"] = 2
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_counter_system_loader_cause_fail(self):
        # The row excuses only the lone gap: a further cause fails.
        def mutate(d, l, r):
            self.disclose_partial(d)
            d["evidence"]["gap_classes"]["observation"]["causes"].append(
                "loader_discovery")
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_counter_system_rowless_lone_fail(self):
        # The row is mandatory on the metrics lane: a row-less lone
        # shape carries no typed cause and fails (the producer
        # always files it with gaps).
        def mutate(d, l, r):
            self.disclose_partial(d)
            d["evidence"]["skipped"] = []
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_counter_system_mistyped_row_fail(self):
        # The cause is exact: the same name with a wrong reason is
        # not the product-emitted typed row and fails.
        def mutate(d, l, r):
            self.disclose_partial(d)
            d["evidence"]["skipped"] = [
                {"name": self.ROW["name"], "reason": "some other scope"}]
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_counter_system_complete_with_gap_fail(self):
        # (a) A run with a gap row never reads COMPLETE: the arm
        # refuses at the gap gate (terminal consistency is the
        # backstop, with its own message).
        def mutate(d, l, r):
            self.disclose_partial(d)
            d["evidence"].update(completeness="COMPLETE",
                                 verdict_detail="clean_proven")
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_counter_system_wrong_detail_fail(self):
        # (a) The verdict pair is exact: PARTIAL with a detail the
        # counters do not recompute to fails at the gap gate.
        def mutate(d, l, r):
            self.disclose_partial(d)
            d["evidence"].update(verdict_detail="attribution_only")
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_counter_system_count_mismatch_fail(self):
        # (b) The arm never waives exact owned counts: one
        # disagreed call beside the gap row fails at the ledger
        # check, proving the arm opens only the gap gate.
        def mutate(d, l, r):
            self.disclose_partial(d)
            d["functions"][0]["calls"] += 1
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("owned target count differs from independent ledger",
                      result["detail"])

    def test_counter_system_admitted_gap_fail(self):
        # (d) An admitted member could be the workload itself, so an
        # admitted gap fails the cell.
        def mutate(d, l, r):
            self.disclose_partial(d)
            d["evidence"]["pid_descendant_gaps_admitted"] = 1
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_counter_system_provider_linked_hints_fail(self):
        # A gap subject that links the watched provider is possible
        # real loss and is refused even beside exact counts.
        def mutate(d, l, r):
            self.disclose_partial(d)
            d["evidence"]["gap_exe_hints"] = {"links_provider": 1}
        result = self.run_case(mutate, cell="counter-counts-system", want=1)
        self.assertIn("partial gap subject links the watched provider",
                      result["detail"])

    def test_metrics_cgroup_partial_row_still_fails(self):
        # Owned by lane v072-metrics-cgroup: its gap is an admitted
        # workload member, not an unmatched exit; this lane must not
        # accidentally cover it. Flip to pass only with that lane's
        # proof and design.
        def mutate(d, l, r):
            self.disclose_partial(d)
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])


class MetricsCgroupForkPinTests(unittest.TestCase):
    """KI-38 pin: metrics-cgroup asserts the documented fork shape
    with exact equality on typed records (site table C1..C15).

    The engine counts one pid_descendant_gaps per mid-run admission,
    so the fork child of the cgroup workload always reads PARTIAL
    with exact owned counts. C9 (exact shape fails) lives beside the
    profile twin as test_metrics_cgroup_exact_shape_fails_until_fork_proof.
    """
    run_case = BreadthTests.run_case

    QUAL = "owned-provider-counts-with-partial-verdict"
    GAP = "lossy or unknown observation gap class"
    NAMED_SKIP = {"name": "discovery subject", "reason": "discovery unavailable"}
    SHORT_LIVED_ROW = dict(_ORACLE_MOD["METRICS_SHORT_LIVED_SKIP"])

    def disclose_fork(self, report, ledger, *, report_calls=500,
                      ledger_calls=500, children=(124,)):
        for row in report["functions"]:
            row["calls"] = report_calls
        report["evidence"].update(
            completeness="PARTIAL", verdict_detail="concrete_gap",
            pid_descendant_gaps=1, pid_descendant_gaps_admitted=1)
        report["evidence"]["gap_classes"]["observation"] = {
            "status": "lossy", "causes": ["pid_descendant_gaps"]}
        out = []
        for line in ledger:
            if line.startswith("LEDGER "):
                payload = json.loads(line[len("LEDGER "):])
                for fn in payload["functions"]:
                    fn["attempts"] = ledger_calls
                    fn["successful"] = ledger_calls
                line = "LEDGER " + json.dumps(payload)
            out.append(line)
            if line.startswith("READY "):
                out.extend("CHILD pid=%d" % pid for pid in children)
        ledger[:] = out

    def test_metrics_cgroup_fork_partial_passes(self):
        # C1: the documented fork shape passes with the partial
        # qualification; the passing counts prove the child's calls
        # were observed.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
        result = self.run_case(mutate, cell="metrics-cgroup")
        self.assertEqual(result["qualification"], self.QUAL)
        self.assertIn("disclosed PARTIAL fork gap", result["detail"])
        self.assertIn("pid_descendant_gaps=1", result["detail"])
        self.assertIn("pid_descendant_gaps_admitted=1", result["detail"])
        self.assertNotIn("ambient", result["qualification"] + result["detail"])

    def test_metrics_cgroup_fork_partial_second_cause_fails(self):
        # C2: causes must equal ["pid_descendant_gaps"]; a second
        # cause fails even with its counter set.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"]["causes"].append(
                "multi_rebuild_gaps")
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_any_skip_row_fails(self):
        # C3: skipped must equal []. The causes stay exact so the
        # shape isolates the skipped check: dropping it would let
        # the shape past the gap gate to the terminal backstop.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["skipped"] = [dict(self.NAMED_SKIP)]
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_short_lived_row_fails(self):
        # C3: the metrics short-lived row is not the fork shape
        # either; it fails beside the gap.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["skipped"] = [dict(self.SHORT_LIVED_ROW)]
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_two_gaps_fail(self):
        # C4: the ceiling is exactly one; admitted stays 1 so the
        # shape isolates the gaps check.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["pid_descendant_gaps"] = 2
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_zero_gaps_fail(self):
        # C4: the floor is exactly one too.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["pid_descendant_gaps"] = 0
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_never_seen_gap_fails(self):
        # C5: admitted must equal gaps; a never-followed gap fails.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["pid_descendant_gaps_admitted"] = 0
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_no_child_fails(self):
        # C6: exactly one CHILD line; none fails.
        def mutate(d, l, r):
            self.disclose_fork(d, l, children=())
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_two_children_fail(self):
        # C6: exactly one CHILD line; two fail.
        def mutate(d, l, r):
            self.disclose_fork(d, l, children=(124, 125))
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_half_ledger_fails(self):
        # C7: the ledger reads 500 attempts per function (2 x 250);
        # a half ledger fails at the gap gate, not just at counts.
        def mutate(d, l, r):
            self.disclose_fork(d, l, ledger_calls=250)
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_complete_verdict_fails(self):
        # C8: a run with the fork gap never reads COMPLETE.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"].update(completeness="COMPLETE",
                                 verdict_detail="clean_proven")
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_shape_on_metrics_pid_fails(self):
        # C10: the arm is cell-gated; the same shape on the pid twin
        # still fails.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
        result = self.run_case(mutate, cell="metrics-pid", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_shape_on_profile_cgroup_files_typed(self):
        # C10: the metrics arm is cell-gated; the same shape on the
        # profile twin reports the typed KI-33 record instead of
        # passing (that cell keeps its expected-failure, now issued
        # by the oracle only after every other check passes).
        def mutate(d, l, r):
            self.disclose_fork(d, l)
        result = self.run_case(mutate, cell="profile-cgroup", want=1)
        self.assertEqual(result["qualification"], "expected-failure")
        self.assertIn("KNOWN-FAILING (KI-33)", result["detail"])

    def test_metrics_cgroup_fork_partial_event_loss_fails(self):
        # C11: owned loss beside the fork shape fails at the loss
        # check, which runs before the gap gate.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["event_loss"] = 1
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn("loss or unknown event_loss", result["detail"])

    def test_metrics_cgroup_fork_partial_bool_gaps_fails(self):
        # C12: the gaps counter is int-typed; a JSON true (True == 1
        # in Python) fails at the gap gate, never qualifying.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["pid_descendant_gaps"] = True
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_bool_admitted_fails(self):
        # C13: the admitted counter is int-typed too; a JSON true
        # fails at the gap gate.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["pid_descendant_gaps_admitted"] = True
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_exact_status_fails(self):
        # C14: the observation status must read lossy; an exact
        # status beside the gap cause fails at the gap gate (the
        # terminal verdict recompute is the backstop).
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "exact", "causes": ["pid_descendant_gaps"]}
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])

    def test_metrics_cgroup_fork_partial_modules_skipped_fails(self):
        # C15: modules_skipped must equal []. The causes stay exact
        # so the shape isolates the modules check: dropping it would
        # let the shape past the gap gate to the terminal backstop.
        def mutate(d, l, r):
            self.disclose_fork(d, l)
            d["evidence"]["modules_skipped"] = [dict(self.NAMED_SKIP)]
        result = self.run_case(mutate, cell="metrics-cgroup", want=1)
        self.assertIn(self.GAP, result["detail"])


if __name__ == "__main__":
    unittest.main()
