# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Public CLI oracle entrypoint controls; all expectations are independent."""

import ast
import copy
import ctypes
import hashlib
import io
import json
import mmap
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources
ORACLE = ROOT / "scripts/public-cli-oracle.py"
_ORACLE_MOD = runpy.run_path(str(ORACLE))
SHELL = ROOT / "scripts/qualify-public-cli.sh"
PIN = ROOT / "scripts/mapped-provider-pin.py"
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


def independent_mapping_identity(path):
    # A separate Python mmap API and parser derive expectations, never the
    # production pin helper or the fixture/capture outputs under test.
    with open(path, "rb") as stream:
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_COPY) as view:
            address = ctypes.addressof(ctypes.c_char.from_buffer(view))
            matches = []
            for line in Path("/proc/self/maps").read_text().splitlines():
                fields = line.split()
                low, high = [int(bound, 16) for bound in fields[0].split("-")]
                if low <= address < high:
                    matches.append(([int(part, 16) for part in fields[3].split(":")],
                                    int(fields[4])))
            assert len(matches) == 1, "independent mapping has no unique maps anchor"
            return matches[0]


def inputs(*, metrics=False, system=False):
    calls = 500 if system else 7
    scope = "system" if system else "pid"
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
                        "scope_filter": None if system else "perf-task+bpf"},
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
    receipt = {"schema": "p11scope/public-cli-receipt/v1", "cell": "profile-pid",
               "scope": scope, "count_domain": "owned-provider",
               "launched_pid": 123, "generation": 456,
               "ready_pid": 123, "ready_generation": 456,
               "workload_ready": True, "capture_ready": True, "gate_released": True,
               "observer_exit": 0, "workload_exit": 0, "ledger_complete": True,
               "provider_before": provider_pin(), "provider_after": provider_pin()}
    return report, ledger, receipt


MT_NAMES = ("C_GenerateRandom", "C_DigestInit", "C_DigestUpdate", "C_DigestFinal",
            "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal", "C_GetSessionInfo")
MT_SYSTEM_CHILDREN = (124, 125, 126, 127)


def mt_rv_key(rv):
    return "0x%016x" % rv


def mt_row_ledger(name, calls):
    return {"name": name, "attempts": calls, "successful": calls,
            "rv_counts": {mt_rv_key(0): calls}}


def inputs_mt_system(*, calls=40):
    # Minimal mt-system fixture for the lone-gap twins: ledger v2 with
    # return maps, 4 distinct children and the 32-open scaffold the
    # oracle requires, plus the profile verdict fields (including the
    # learned_* trio) so the gap gate, not field authority, judges.
    targets = [{"name": name, "dev": [8, 1], "ino": 71,
                "file_offset": 4096 + i * 16} for i, name in enumerate(MT_NAMES)]
    report = {"schema": "p11scope/observed-profile/v3",
              "lane": "profile", "capture": {"scope": "system", "mode": "profile"},
              "functions": [{"names": [name], "calls": calls, "errors": 0,
                             "in_flight": 0, "pending_returns": 0,
                             "module": dict(OWNED), "module_ambiguous": False,
                             "module_unresolved": False,
                             "rv_counts": dict(mt_row_ledger(name, calls)["rv_counts"]),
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
        attach_backend={"selection": "singles", "fallback": None, "scope_filter": None},
        pid_descendant_gaps=0, multi_rebuild_gaps=0,
        pid_descendant_gaps_admitted=0,
        member_stop_attached=0, member_stop_unattached=0,
        learned_staged_files=0, learned_event_loss=0,
        learned_cap_skipped=0, learned_proof_gaps=0)
    ledger = ["TARGET " + json.dumps(row) for row in targets]
    ledger += ["CHILD pid=%d" % pid for pid in MT_SYSTEM_CHILDREN]
    ledger += ["READY pid=123", "LEDGER " + json.dumps({
        "schema": "p11scope/public-cli-ledger/v2", "pid": 123, "complete": True,
        "functions": [mt_row_ledger(name, calls) for name in MT_NAMES]})]
    ledger += ["SCAFFOLD " + json.dumps({"opens_attempted": 32, "opens_ok": 32,
                                        "closes": 32, "finalizes": 1})]
    receipt = {"schema": "p11scope/public-cli-receipt/v1", "cell": "mt-system",
               "scope": "system", "count_domain": "owned-provider",
               "launched_pid": 123, "generation": 456,
               "ready_pid": 123, "ready_generation": 456,
               "workload_ready": True, "capture_ready": True, "gate_released": True,
               "observer_exit": 0, "workload_exit": 0, "ledger_complete": True,
               "provider_before": provider_pin(), "provider_after": provider_pin()}
    return report, ledger, receipt


def replace_successful_totals(report, ledger, totals):
    """Keep the independent ledger and observed report coherent for denominator controls."""
    payload = json.loads(ledger[-1][len("LEDGER "):])
    for row, total in zip(payload["functions"], totals):
        row.update(attempts=total, successful=total)
    ledger[-1] = "LEDGER " + json.dumps(payload)
    for row, total in zip(report["functions"], totals):
        row["calls"] = total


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


class OracleTests(unittest.TestCase):
    def run_case(self, mutate=None, *, cell="profile-pid", want=0,
                 allow_pid_descendant_gaps=False, census=None,
                 python_flags=()):
        report, ledger, receipt = inputs(metrics=cell == "metrics-pid", system=cell == "system")
        receipt["cell"] = cell
        if mutate:
            mutate(report, ledger, receipt)
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            paths = {}
            for key, value in (("report", report), ("receipt", receipt)):
                paths[key] = tmp / key
                text = json.dumps(value)
                if key == "report" and cell == "trace-pid":
                    text = "CALL -> done\n" * 42
                paths[key].write_text(text)
            paths["ledger"] = tmp / "ledger"
            paths["ledger"].write_text("\n".join(ledger) + "\n")
            args = [sys.executable, "-I", *python_flags, str(ORACLE),
                    "--cell", cell, *sum((["--" + key, str(path)]
                                         for key, path in paths.items()), [])]
            if allow_pid_descendant_gaps:
                args.append("--allow-pid-descendant-gaps")
            if census is not None:
                census_path = tmp / "census"
                census_path.write_text(census)
                args += ["--census", str(census_path)]
            proc = subprocess.run(args, capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, want, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["cell"], cell)
        self.assertEqual(result["pass"], want == 0)
        return result

    def test_valid_profile(self):
        self.run_case()

    def test_valid_metrics(self):
        self.run_case(cell="metrics-pid")

    def test_benign_loader_hit_stays_exact(self):
        def benign(report, ledger, receipt):
            report["evidence"]["loader_discovery"] = {
                "strategies": {"debug_state_every_hit": 1, "dlopen_return": 0,
                               "unavailable": 0},
                "dlopen_timing": {"qualified_pre_constructor": 0,
                                  "known_pre_relocation": 0, "unproven": 1,
                                  "none": 0, "pause_protected": 0},
                "initial_set_timing": {"qualified_pre_constructor": 0,
                                       "known_pre_relocation": 0, "unproven": 0,
                                       "none": 0, "pause_protected": 0},
                "initial_set_capture": {"eligible": 0, "none": 0,
                                        "pause_protected": 0},
                "hits": 1, "benign_hits": 1, "state_read_failures": 0,
            }
        self.run_case(benign)

    def test_benign_key_present_on_clean_capture(self):
        self.run_case(lambda d, l, r: d["evidence"]["loader_discovery"].update(benign_hits=0))

    def test_benign_above_hits_is_refused(self):
        oracle = runpy.run_path(str(ORACLE))
        report, ledger, receipt = inputs()
        report["evidence"]["loader_discovery"].update(
            strategies={"debug_state_every_hit": 1, "dlopen_return": 0,
                        "unavailable": 0},
            dlopen_timing={"qualified_pre_constructor": 0,
                           "known_pre_relocation": 0, "unproven": 1,
                           "none": 0, "pause_protected": 0},
            hits=1, benign_hits=2)
        with self.assertRaisesRegex(oracle["EvidenceError"], "above"):
            oracle["judge"](json.dumps(report), "\n".join(ledger) + "\n",
                            receipt, "profile-pid")

    def test_system_six_500_call_totals_pass(self):
        self.run_case(cell="system")

    def test_system_seven_call_smoke_cannot_qualify(self):
        self.run_case(lambda d, l, r: replace_successful_totals(d, l, (7,) * 6),
                      cell="system", want=1)

    def test_system_six_499_call_totals_cannot_qualify(self):
        self.run_case(lambda d, l, r: replace_successful_totals(d, l, (499,) * 6),
                      cell="system", want=1)

    def test_system_compensated_499_501_totals_cannot_qualify(self):
        for index in range(6):
            totals = [500] * 6
            totals[index], totals[(index + 1) % 6] = 499, 501
            self.assertEqual(sum(totals), 3000)
            with self.subTest(deficient=NAMES[index]):
                self.run_case(lambda d, l, r: replace_successful_totals(d, l, totals),
                              cell="system", want=1)

    def test_system_report_must_match_each_independent_total(self):
        for index in range(6):
            with self.subTest(target=NAMES[index]):
                self.run_case(lambda d, l, r: d["functions"][index].update(calls=499),
                              cell="system", want=1)

    def test_system_target_identity_failures_cannot_qualify(self):
        mutations = {
            "missing": lambda d, l, r: l.pop(0),
            "duplicate": lambda d, l, r: l.insert(0, l[0]),
            "foreign": lambda d, l, r: d["functions"][0]["target"].update(object=FOREIGN),
        }
        for fault, mutate in mutations.items():
            with self.subTest(fault=fault):
                self.run_case(mutate, cell="system", want=1)

    def test_system_loss_and_pending_returns_fail(self):
        mutations = {
            "loss": lambda d, l, r: d["evidence"].update(event_loss=1),
            "pending": lambda d, l, r: d["functions"][0].update(pending_returns=1),
            "in-flight": lambda d, l, r: d["functions"][0].update(in_flight=1),
        }
        for fault, mutate in mutations.items():
            with self.subTest(fault=fault):
                self.run_case(mutate, cell="system", want=1)

    def test_system_unproven_drain_cannot_be_complete(self):
        self.run_case(lambda d, l, r: d["evidence"].update(drain_proven=False),
                      cell="system", want=1)

    def test_foreign_provider_equal_counts_fails(self):
        self.run_case(lambda d, l, r: [f["target"].update(object=FOREIGN)
                                      for f in d["functions"]], want=1)

    def test_swapped_physical_offsets_fails_even_with_equal_counts(self):
        def mutate(d, l, r):
            d["functions"][0]["target"]["file_offset"], d["functions"][1]["target"]["file_offset"] = (
                d["functions"][1]["target"]["file_offset"], d["functions"][0]["target"]["file_offset"])
        self.run_case(mutate, want=1)

    def test_path_reused_changed_identity_fails(self):
        self.run_case(lambda d, l, r: r.update(provider_after=FOREIGN), want=1)

    def test_split_stat_maps_device_with_independent_anchor_passes(self):
        self.run_case()

    def test_same_inode_hash_wrong_mapped_device_fails(self):
        def mutate(d, l, r):
            for pin in (r["provider_before"], r["provider_after"]):
                pin["dev"] = [0, 38]
        self.run_case(mutate, want=1)

    def test_changed_private_fd_identity_fails(self):
        self.run_case(lambda d, l, r: r["provider_after"]["file_identity"].update(dev=[0, 39]), want=1)

    def test_changed_provider_hash_fails(self):
        self.run_case(lambda d, l, r: r["provider_after"].update(sha256="c" * 64), want=1)

    def test_missing_mapping_anchor_fails(self):
        self.run_case(lambda d, l, r: r["provider_before"].pop("mapping"), want=1)

    def test_invalid_mapping_anchor_fails(self):
        for key, value in (("dev", [0, 38]), ("ino", 72), ("file_offset", 4096),
                           ("length", 0), ("permissions", "r-xp")):
            with self.subTest(key=key):
                self.run_case(lambda d, l, r: r["provider_before"]["mapping"].update({key: value}), want=1)

    def test_missing_or_invalid_private_fd_identity_fails(self):
        for value in (None, {}, {"dev": [0, 38], "ino": 72, "size": 8192,
                                "mtime_ns": 123, "ctime_ns": 456}):
            with self.subTest(value=value):
                self.run_case(lambda d, l, r: r["provider_before"].update(file_identity=value), want=1)

    def test_mapping_anchor_bool_device_fails(self):
        self.run_case(lambda d, l, r: r["provider_before"]["mapping"].update(dev=[8, True]), want=1)

    def test_missing_first_call_fails(self):
        self.run_case(lambda d, l, r: d["functions"][0].update(calls=6), want=1)

    def test_duplicate_ledger_fails(self):
        self.run_case(lambda d, l, r: l.append(l[-1]), want=1)

    def test_missing_ledger_fails(self):
        self.run_case(lambda d, l, r: l.pop(), want=1)

    def test_observer_nonzero_fails(self):
        self.run_case(lambda d, l, r: r.update(observer_exit=17), want=1)

    def test_workload_nonzero_fails(self):
        self.run_case(lambda d, l, r: r.update(workload_exit=1), want=1)

    def test_owned_refusal_fails(self):
        self.run_case(lambda d, l, r: d["evidence"].update(discovery=[], modules_skipped=[
            {"name": "/owned.so", "reason": "capacity"}]), want=1)

    def test_unrelated_system_traffic_passes_owned_provider_only(self):
        def mutate(d, l, r):
            d["functions"].append({"names": ["unknown"], "calls": 91, "errors": 0, "in_flight": 0, "pending_returns": 0,
                "module": dict(FOREIGN), "module_ambiguous": False, "module_unresolved": False,
                "target": {"object": dict(FOREIGN), "file_offset": 4096}})
        result = self.run_case(mutate, cell="system")
        self.assertEqual(result["qualification"], "owned-provider-counts")
        self.assertIn("per-caller", result["detail"])

    def test_shared_domain_nonqualifying(self):
        self.run_case(lambda d, l, r: r.update(count_domain="shared"), cell="system", want=2)

    def test_absent_identity_nonqualifying(self):
        self.run_case(lambda d, l, r: d["functions"][0]["target"].update(object=None), want=2)

    def test_duplicate_target_fails(self):
        self.run_case(lambda d, l, r: l.insert(0, l[0]), want=1)

    def test_duplicate_observed_target_fails(self):
        self.run_case(lambda d, l, r: d["functions"].append(copy.deepcopy(d["functions"][0])), want=1)

    def test_generation_mismatch_fails(self):
        self.run_case(lambda d, l, r: r.update(ready_generation=457), want=1)

    def test_loss_fails(self):
        self.run_case(lambda d, l, r: d["evidence"].update(event_loss=1), want=1)

    def test_bool_count_fails(self):
        self.run_case(lambda d, l, r: d["functions"][0].update(calls=True), want=1)

    def test_run_exact_requires_confirmed_pause(self):
        # WP-4: run-short/run-cover are exact, not smoke. Default inputs carry
        # pause none and must fail; a confirmed pause with an exited child passes.
        # Run-tree (v0.7.0): owned runs capture at cgroup scope, so both
        # arms build cgroup inputs; the first still fails on the pause.
        def tree_scope(d, l, r):
            d["capture"]["scope"] = "cgroup"
            r["scope"] = "cgroup"
            d["evidence"]["attach_backend"]["scope_filter"] = None
        self.run_case(tree_scope, cell="run-short", want=1)
        def confirmed(d, l, r):
            tree_scope(d, l, r)
            d["evidence"].update(pause="sigstop", pause_attempts=1, pause_confirmed=1, pause_partial=0)
            d["evidence"]["child_still_running"] = False
        self.run_case(confirmed, cell="run-short", want=0)

    def test_trace_malformed_stream_fails(self):
        # WP-4: trace-pid applies the loss identity; the old arrow-only smoke
        # text without CAPTURE/COUNT_EVIDENCE/EVIDENCE must fail. Valid streams
        # that satisfy the identity remain nonqualifying (see breadth suite).
        self.run_case(cell="trace-pid", want=1)

    def test_real_clean_verdict_passes(self):
        self.run_case(cell="verdict-pid")

    def test_kernel_capture_halted_fails(self):
        self.run_case(lambda d,l,r: d["evidence"]["kernel_control"].update(capture_halted=True), want=1)

    def test_lossy_gap_class_fails(self):
        self.run_case(lambda d,l,r: d["evidence"]["gap_classes"]["observation"].update(status="lossy",causes=["provider_changed"]), want=1)

    def test_missing_loss_counter_fails(self):
        self.run_case(lambda d,l,r: d["evidence"].pop("discovery_ring_loss"), want=1)

    def test_shared_domain_with_loss_fails(self):
        def mutate(d,l,r):
            r["count_domain"] = "shared"
            d["evidence"]["event_loss"] = 1
        self.run_case(mutate, cell="system", want=1)

    def test_wrong_capture_scope_fails(self):
        self.run_case(lambda d,l,r: d["capture"].update(scope="system"), want=1)

    def test_ambiguous_owned_row_nonqualifying(self):
        self.run_case(shared_owned_row, want=2)

    def test_ready_after_ledger_fails(self):
        self.run_case(lambda d,l,r: l.reverse(), want=1)

    def test_duplicate_ready_fails(self):
        self.run_case(lambda d,l,r: l.insert(6, "READY pid=123"), want=1)

    def test_owned_observed_error_conflicts_with_successful_ledger(self):
        self.run_case(lambda d,l,r: d["functions"][0].update(errors=1), want=1)

    def test_owned_pending_return_fails(self):
        self.run_case(lambda d,l,r: d["functions"][0].update(pending_returns=1), want=1)

    def test_partial_clean_proven_verdict_is_inconsistent(self):
        self.run_case(lambda d,l,r: d["evidence"].update(completeness="PARTIAL"), cell="verdict-pid", want=1)


def shared_owned_row(d, l, r):
    d["functions"][0].update(module=None, module_ambiguous=True)
    d["evidence"].update(module_ambiguous=1, completeness="PARTIAL", verdict_detail="attribution_only")
    d["evidence"]["gap_classes"]["attribution"] = {"status": "withheld", "causes": ["module_ambiguous"]}


def unresolved_extra_row(d, l, r):
    d["functions"].append({"names": ["unknown"], "calls": 0, "errors": 0, "in_flight": 0,
        "pending_returns": 0, "module": None, "module_ambiguous": False, "module_unresolved": True,
        "target": {"object": None, "file_offset": 9999}})
    d["evidence"].update(module_unresolved_slots=1, completeness="PARTIAL", verdict_detail="attribution_only")
    d["evidence"]["gap_classes"]["attribution"] = {"status": "withheld", "causes": ["module_unresolved_slots"]}


class ReviewFixTests(unittest.TestCase):
    run_case = OracleTests.run_case

    def test_r1_missing_ownership_fields_fail(self):
        for key in ("module", "module_ambiguous", "module_unresolved"):
            with self.subTest(key=key):
                self.run_case(lambda d,l,r: d["functions"][0].pop(key), want=1)

    def test_r1_malformed_ownership_flags_fail(self):
        for value in (None, "true", "false", 0, 1):
            with self.subTest(value=value):
                self.run_case(lambda d,l,r: d["functions"][0].update(module_ambiguous=value), want=1)

    def test_r1_null_module_without_reason_fails(self):
        self.run_case(lambda d,l,r: d["functions"][0].update(module=None), want=1)

    def test_r1_nonnull_module_with_ambiguity_fails(self):
        self.run_case(lambda d,l,r: d["functions"][0].update(module_ambiguous=True), want=1)

    def test_r1_two_ownership_reasons_fail(self):
        def mutate(d,l,r):
            shared_owned_row(d,l,r)
            d["functions"][0]["module_unresolved"] = True
        self.run_case(mutate, want=1)

    def test_r1_malformed_module_identity_fails(self):
        self.run_case(lambda d,l,r: d["functions"][0].update(module={"path": "/owned.so"}), want=1)

    def test_r2_unproven_terminal_cannot_be_complete(self):
        def mutate(d,l,r):
            d["evidence"]["drain_proven"] = False
            d["evidence"]["stop_quiescence"]["state"] = "unproven"
            d["evidence"]["gap_classes"]["settlement"] = "unproven"
        self.run_case(mutate, cell="verdict-pid", want=1)

    def test_r2_degraded_semantics_cannot_be_clean(self):
        def mutate(d,l,r):
            d["evidence"]["semantic_capture_failures"] = 1
            d["evidence"]["gap_classes"]["semantics"] = {"status": "degraded", "causes": ["semantic_capture_failures"]}
        self.run_case(mutate, cell="verdict-pid", want=1)

    def test_r2_missing_terminal_authority_fails(self):
        for key in ("drain_proven", "stop_quiescence"):
            with self.subTest(key=key):
                self.run_case(lambda d,l,r: d["evidence"].pop(key), cell="verdict-pid", want=1)

    def test_r2_post_q_record_cannot_prove_drain(self):
        self.run_case(lambda d,l,r: d["evidence"]["stop_quiescence"].update(post_q_events=True), cell="verdict-pid", want=1)

    def test_r2_owned_refusal_cannot_hide_in_retained_discovery(self):
        self.run_case(lambda d,l,r: d["evidence"].update(modules_skipped=[
            {"name": "/owned.so", "reason": "capacity"}]), want=1)

    def test_r2_valid_unproven_terminal_stays_partial(self):
        def mutate(d,l,r):
            d["evidence"].update(completeness="PARTIAL", verdict_detail="clean_but_unproven", drain_proven=False)
            d["evidence"]["stop_quiescence"]["state"] = "unproven"
            d["evidence"]["gap_classes"]["settlement"] = "unproven"
        self.run_case(mutate, cell="verdict-pid")

    def test_r4_deficit_with_unrelated_unknown_row_fails(self):
        def mutate(d,l,r):
            unresolved_extra_row(d,l,r)
            d["functions"][0]["calls"] = 6
        self.run_case(mutate, want=1)

    def test_r4_deficit_with_shared_owned_row_fails(self):
        def mutate(d,l,r):
            shared_owned_row(d,l,r)
            d["functions"][0]["calls"] = 6
        self.run_case(mutate, want=1)

    def test_r4_missing_owned_row_with_shared_domain_fails(self):
        def mutate(d,l,r):
            d["functions"].pop(0)
            r["count_domain"] = "shared"
        self.run_case(mutate, want=1)

    def test_r4_unknown_row_without_definite_failure_nonqualifying(self):
        self.run_case(unresolved_extra_row, want=2)


class ProfileVerdictModeTests(unittest.TestCase):
    run_case = OracleTests.run_case

    def test_profile_selection_aware_positive(self):
        def check(d, l, r):
            self.assertEqual(d["lane"], "profile")
            self.assertEqual(d["capture"]["mode"], "profile")
            self.assertEqual(set(d["evidence"]["interface_selection"]),
                             {"providers", "standard_exports", "inventory_surfaces", "tuples", "selection_truncated"})
            self.assertEqual(d["evidence"]["pid_descendant_gaps"], 0)
            self.assertEqual(d["evidence"]["multi_rebuild_gaps"], 0)
        self.run_case(check, cell="verdict-pid")

    def test_profile_missing_selection_fails(self):
        self.run_case(lambda d, l, r: d["evidence"].pop("interface_selection"),
                      cell="verdict-pid", want=1)

    def test_profile_omitted_selection_cannot_hide_gap(self):
        for key in ("pid_descendant_gaps", "multi_rebuild_gaps"):
            with self.subTest(key=key):
                def mutate(d, l, r):
                    d["evidence"][key] = 1
                    del d["evidence"]["interface_selection"]
                self.run_case(mutate, cell="verdict-pid", want=1)

    def test_profile_nonzero_gap_cannot_be_clean(self):
        for key in ("pid_descendant_gaps", "multi_rebuild_gaps"):
            with self.subTest(key=key):
                self.run_case(lambda d, l, r: d["evidence"].update({key: 1}),
                              cell="verdict-pid", want=1)

    def test_profile_missing_gap_counter_fails(self):
        for key in ("pid_descendant_gaps", "multi_rebuild_gaps"):
            with self.subTest(key=key):
                self.run_case(lambda d, l, r: d["evidence"].pop(key),
                              cell="verdict-pid", want=1)

    def test_profile_gap_counter_requires_u64(self):
        for key in ("pid_descendant_gaps", "multi_rebuild_gaps"):
            for value in (None, False, True, 0.0, "0", -1, 2**64):
                with self.subTest(key=key, value=value):
                    self.run_case(lambda d, l, r: d["evidence"].update({key: value}),
                                  cell="verdict-pid", want=1)

    def test_profile_selection_flag_requires_boolean(self):
        for value in (None, 0, 0.0, "false"):
            with self.subTest(value=value):
                self.run_case(lambda d, l, r: d["evidence"]["interface_selection"].update(
                    selection_truncated=value), cell="verdict-pid", want=1)

    def test_profile_selection_lists_required(self):
        for key in ("providers", "standard_exports", "inventory_surfaces", "tuples"):
            with self.subTest(key=key):
                self.run_case(lambda d, l, r: d["evidence"]["interface_selection"].update({key: {}}),
                              cell="verdict-pid", want=1)

    def test_profile_selection_required_keys(self):
        for key in ("providers", "standard_exports", "inventory_surfaces", "tuples", "selection_truncated"):
            with self.subTest(key=key):
                self.run_case(lambda d, l, r: d["evidence"]["interface_selection"].pop(key),
                              cell="verdict-pid", want=1)

    def test_declared_lane_and_mode_must_match_cell_schema(self):
        for cell in ("verdict-pid", "metrics-pid"):
            for key in ("lane", "mode"):
                for value in (None, "metrics" if cell == "verdict-pid" else "profile"):
                    with self.subTest(cell=cell, key=key, value=value):
                        def mutate(d, l, r):
                            destination = d if key == "lane" else d["capture"]
                            if value is None:
                                del destination[key]
                            else:
                                destination[key] = value
                        self.run_case(mutate, cell=cell, want=1)

    def test_metrics_selection_blind_positive(self):
        # v0.7.2 metrics disclosure: the metrics lane stays blind to
        # selection state only; the shared gap and learned counts
        # ride it like the profile lane.
        def check(d, l, r):
            self.assertEqual(d["lane"], "metrics")
            self.assertEqual(d["capture"]["mode"], "metrics")
            self.assertTrue(set(PROFILE_ONLY_FIELDS).isdisjoint(d["evidence"]))
            for key in PROFILE_FIELDS:
                if key not in PROFILE_ONLY_FIELDS:
                    self.assertIn(key, d["evidence"])
        self.run_case(check, cell="metrics-pid")

    def test_metrics_accepts_actual_backend_metadata(self):
        for backend in (
                {"selection": "singles", "fallback": None, "scope_filter": "perf-task+bpf"},
                {"selection": "multi", "fallback": None, "scope_filter": "kernel-pid+bpf"},
                {"selection": "auto", "fallback": "uprobe-multi functional probe failed",
                 "scope_filter": "perf-task+bpf"}):
            with self.subTest(backend=backend):
                self.run_case(lambda d, l, r: d["evidence"].update(attach_backend=backend),
                              cell="metrics-pid")

    def test_metrics_requires_closed_valid_backend_metadata(self):
        changes = {
            "missing": lambda ev: ev.pop("attach_backend"),
            "missing-filter": lambda ev: ev["attach_backend"].pop("scope_filter"),
            "extra": lambda ev: ev["attach_backend"].update(pid=123),
            "wrong-selection": lambda ev: ev["attach_backend"].update(selection="always"),
            "wrong-filter": lambda ev: ev["attach_backend"].update(scope_filter="kernel-pid"),
            "global-filter": lambda ev: ev["attach_backend"].update(scope_filter=None),
            "wrong-fallback": lambda ev: ev["attach_backend"].update(fallback="probe failed"),
            "private-fallback": lambda ev: ev["attach_backend"].update(
                selection="auto", fallback="attach /owned.so failed"),
        }
        for name, change in changes.items():
            with self.subTest(change=name):
                self.run_case(lambda d, l, r: change(d["evidence"]), cell="metrics-pid", want=1)

    def test_metrics_profile_only_inputs_fail(self):
        profile, _, _ = inputs()
        for key in PROFILE_ONLY_FIELDS:
            with self.subTest(key=key):
                self.run_case(lambda d, l, r: d["evidence"].update({key: profile["evidence"][key]}),
                              cell="metrics-pid", want=1)


class RunnerNoiseTests(unittest.TestCase):
    """Ruling CI-GAP-1: hosted host system cell discloses runner noise."""
    run_case = OracleTests.run_case

    def run_case_mt_system(self, mutate=None, *, want=0, census=None,
                           allow_pid_descendant_gaps=False, cell="mt-system"):
        report, ledger, receipt = inputs_mt_system()
        if cell == "mt-system-metrics":
            report["schema"] = "p11scope/observed-profile/v3-metrics"
            report["lane"] = "metrics"
            report["capture"]["mode"] = "metrics"
            # The metrics lane is blind to selection state only: the
            # shared gap and learned counts ride it too (v0.7.2).
            for key in PROFILE_ONLY_FIELDS:
                report["evidence"].pop(key, None)
        receipt["cell"] = cell
        if mutate:
            mutate(report, ledger, receipt)
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            paths = {}
            for key, value in (("report", report), ("receipt", receipt)):
                paths[key] = tmp / key
                paths[key].write_text(json.dumps(value))
            paths["ledger"] = tmp / "ledger"
            paths["ledger"].write_text("\n".join(ledger) + "\n")
            args = [sys.executable, "-I", str(ORACLE),
                    "--cell", cell, *sum((["--" + key, str(path)]
                                         for key, path in paths.items()), [])]
            if allow_pid_descendant_gaps:
                args.append("--allow-pid-descendant-gaps")
            if census is not None:
                census_path = tmp / "census"
                census_path.write_text(census)
                args += ["--census", str(census_path)]
            proc = subprocess.run(args, capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, want, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["cell"], cell)
        self.assertEqual(result["pass"], want == 0)
        return result

    # Retire-window lane (audits F1/G1): the mt-system workload in metrics
    # mode is an exact cell too, with the same typed terminal check.
    def test_mt_system_metrics_exact_passes(self):
        result = self.run_case_mt_system(cell="mt-system-metrics")
        self.assertEqual(result["qualification"], "owned-provider-counts")

    # v0.7.2 metrics disclosure: the fixed scope row a metrics-lane
    # capture files when it loses short-lived processes. Read from
    # the oracle module itself (no test-local copy to drift); the
    # oracle constant is pinned to the producer by
    # test_skip_reason_vocabulary.py.
    METRICS_SCOPE_ROW = dict(_ORACLE_MOD["METRICS_SHORT_LIVED_SKIP"])

    def test_mt_system_metrics_scope_row_passes_with_ambient_gaps(self):
        # The ambient shape plus the one fixed metrics row: exact
        # owned counts with disclosed short-lived loss qualify. The
        # row is a companion: the named discovery skip carries the
        # ambient evidence, as before.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                dict(self.METRICS_SCOPE_ROW),
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, cell="mt-system-metrics")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")

    def test_mt_system_metrics_scope_row_alone_fails_with_multi_gap(self):
        # Fix1: the row alone explains nothing beyond the counted
        # short-lived gaps. Row-only with more than one gap has no
        # discovery-skip or census evidence, so strict fails closed
        # instead of calling it an honest ambient gap.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 3
            d["evidence"]["skipped"] = [dict(self.METRICS_SCOPE_ROW)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, cell="mt-system-metrics")
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_mt_system_metrics_scope_row_alone_fails_with_many_gaps(self):
        # Fix1 twin of the reviewer's synthetic case: row-only with
        # 37 gaps must stay unexplained in strict mode.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 37
            d["evidence"]["skipped"] = [dict(self.METRICS_SCOPE_ROW)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, cell="mt-system-metrics")
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_mt_system_metrics_lone_gap_with_row_passes(self):
        # Fix4: the metrics twin asserts only what is provable --
        # PARTIAL verdict, exact ledger counts, the one typed row,
        # no admitted member -- and is never called ambient. The
        # ceiling stays exactly one.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["skipped"] = [dict(self.METRICS_SCOPE_ROW)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, cell="mt-system-metrics")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-partial-verdict")
        self.assertIn("disclosed PARTIAL gap", result["detail"])

    def test_mt_system_metrics_rowless_lone_gap_fails(self):
        # Fix4: the profile lone arm is mode-gated. A row-less lone
        # gap on a metrics cell carries no typed cause, so it fails
        # closed instead of qualifying as ambient.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["skipped"] = []
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, cell="mt-system-metrics")
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_mt_system_metrics_row_with_midflight_skip_fails(self):
        # Fix1 unrelated-gap twin (skip family): the row does not
        # excuse a mid-flight row, which fails closed in every mode.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"]["skipped"] = [
                dict(self.METRICS_SCOPE_ROW),
                {"name": "discovery subject", "reason": "process exited mid-flight"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, cell="mt-system-metrics")
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_mt_system_metrics_row_with_loader_cause_fails(self):
        # Fix1 unrelated-gap twin (cause family): the row does not
        # excuse a loader-discovery gap; the cause set matches no
        # arm and stays unexplained.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                dict(self.METRICS_SCOPE_ROW),
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy",
                "causes": ["skipped", "pid_descendant_gaps", "loader_discovery"]}
            d["evidence"]["loader_discovery"]["strategies"]["unavailable"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, cell="mt-system-metrics")
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_mt_system_metrics_scope_row_passes_relaxed(self):
        # The hosted runner-noise arm accepts the row the same way.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 5
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                dict(self.METRICS_SCOPE_ROW),
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(
            mutate, cell="mt-system-metrics", allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")

    def test_mt_system_metrics_scope_row_alone_passes_relaxed(self):
        # Fix1: row-only multi-gap still qualifies under the explicit
        # runner-noise flag. Relaxed acceptance depends on the flag
        # (like the pre-existing ok_noise skipless shape), not on
        # the row: the same shape fails strict above.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 3
            d["evidence"]["skipped"] = [dict(self.METRICS_SCOPE_ROW)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(
            mutate, cell="mt-system-metrics", allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")

    def test_mt_system_profile_with_metrics_row_fails(self):
        # The row rides metrics documents only: a profile document
        # carrying it is a producer bug and fails closed.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                dict(self.METRICS_SCOPE_ROW),
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_mt_system_metrics_duplicate_scope_row_fails(self):
        # The producer files exactly one row: two identical rows fail.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"]["skipped"] = [
                dict(self.METRICS_SCOPE_ROW),
                dict(self.METRICS_SCOPE_ROW),
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, cell="mt-system-metrics")
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_mt_system_metrics_malformed_skipped_fails_clean(self):
        # Fix1 hardening: a null skipped field fails closed at the
        # gap gate with the finite reason, never with a harness
        # traceback (the strip logic degrades a non-list to empty).
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"]["skipped"] = None
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, cell="mt-system-metrics")
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_mt_system_metrics_coverage_retired_fails(self):
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, cell="mt-system-metrics")
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_mt_system_cells_refuse_a_retired_slot_count_on_exact_observation(self):
        # Typed check: an exact observation class never excuses a nonzero
        # retired-slot count (both modes).
        for cell in ("mt-system", "mt-system-metrics"):
            def mutate(d, l, r):
                d["evidence"]["coverage_retired_slots"] = 1
            result = self.run_case_mt_system(mutate, want=1, cell=cell)
            self.assertIn("counting coverage retired mid-capture", result["detail"])

    def test_mt_system_cells_refuse_a_missing_retired_slot_count(self):
        for cell in ("mt-system", "mt-system-metrics"):
            def mutate(d, l, r):
                del d["evidence"]["coverage_retired_slots"]
            result = self.run_case_mt_system(mutate, want=1, cell=cell)
            self.assertIn("counting coverage retired mid-capture", result["detail"])

    def test_mt_system_cells_refuse_exact_observation_with_a_gap_verdict(self):
        for cell in ("mt-system", "mt-system-metrics"):
            def mutate(d, l, r):
                d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            result = self.run_case_mt_system(mutate, want=1, cell=cell)
            self.assertIn("exact terminal verdict", result["detail"])

    # Retire-window lane r2: trace cells (mt-system-trace among them)
    # return before the profile/metrics typed check, so trace_judge
    # carries its own typed retired-slot check. The fixtures keep an
    # exact observation, so only that check can refuse them.
    @staticmethod
    def trace_stream(evidence_update=None, drop=()):
        calls = ["00:00:01.%06d pid 7 tid 7 C_Digest -> CKR_OK 3.0us" % index
                 for index in range(2)]
        evidence = {key: 0 for key in runpy.run_path(str(ORACLE))["LOSS_COUNTERS"]}
        evidence.update({
            "coverage_retired_slots": 0,
            "gap_classes": {"observation": {"status": "exact", "causes": []}},
            "drain_proven": True, "final_drain": True,
            "completeness": "COMPLETE", "verdict_detail": "clean_proven",
            "trace_truncated": False, "semantic_capture_failures": 0})
        evidence.update(evidence_update or {})
        for key in drop:
            del evidence[key]
        counts = {"stats_entered": 2, "stats_returned": 2, "raw_calls": 2}
        return "\n".join(["CAPTURE privacy=allowlisted", *calls,
                          "COUNT_EVIDENCE " + json.dumps(counts),
                          "EVIDENCE " + json.dumps(evidence)]) + "\n"

    def test_trace_judge_exact_stream_passes(self):
        oracle = runpy.run_path(str(ORACLE))
        oracle["trace_judge"](self.trace_stream(), {"C_Digest": 2})

    def test_trace_judge_refuses_a_retired_slot_count(self):
        oracle = runpy.run_path(str(ORACLE))
        for bad, drop in (({"coverage_retired_slots": 1}, ()),
                          ({"coverage_retired_slots": True}, ()),
                          ({"coverage_retired_slots": "0"}, ()),
                          ({}, ("coverage_retired_slots",))):
            with self.subTest(bad=bad, drop=drop):
                with self.assertRaisesRegex(oracle["EvidenceError"],
                                            "trace counting coverage retired mid-capture"):
                    oracle["trace_judge"](self.trace_stream(bad, drop), {"C_Digest": 2})

    # Smoke ambient arm (v0.7.3): mt-system-trace admits the ambient
    # cause family (the COUNT twins' disclosure shapes) while still
    # reporting Nonqualifying, so ambient bursts no longer fail a
    # cell that can never pass. Killing tests both ways: the
    # diagnosis shapes pass the gate, and every non-ambient shape
    # still fails it.
    @staticmethod
    def trace_ambient_stream(*, causes, gaps, skipped=(), terminal=("PARTIAL", "concrete_gap"),
                             admitted=0, modules_skipped=(), extra=None):
        update = {
            "gap_classes": {"observation": {"status": "lossy", "causes": list(causes)}},
            "skipped": list(skipped),
            "modules_skipped": list(modules_skipped),
            "pid_descendant_gaps": gaps,
            "pid_descendant_gaps_admitted": admitted,
            "completeness": terminal[0], "verdict_detail": terminal[1],
        }
        update.update(extra or {})
        return RunnerNoiseTests.trace_stream(update)

    def test_trace_judge_mt_system_trace_admits_burst_gaps_without_skips(self):
        # Diagnosis iter 9/18: 35-36 never-seen exits, no skip, exact
        # owned counts, zero loss, proven drain.
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=["pid_descendant_gaps"], gaps=36)
        oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_admits_ambient_skip_plus_gaps(self):
        # Ambient skip-plus-gaps shape: 70 never-seen exits beside the
        # one NAMED discovery deferral (the previous lane's skip row).
        # This is NOT this diagnosis's iter 8: that run carried the
        # {discovery subject, process exited mid-flight} row, which
        # the arm refuses (see the midflight twin below and open
        # residual R1 in the fix1 report) — the 70-gap count is
        # shared, the row is not.
        oracle = runpy.run_path(str(ORACLE))
        named = oracle["DISCLOSABLE_DISCOVERY_SKIP"]
        stream = self.trace_ambient_stream(causes=["skipped", "pid_descendant_gaps"],
                                           gaps=70, skipped=[named])
        oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_admits_quiet_single_skip(self):
        oracle = runpy.run_path(str(ORACLE))
        named = oracle["DISCLOSABLE_DISCOVERY_SKIP"]
        stream = self.trace_ambient_stream(causes=["skipped"], gaps=0, skipped=[named])
        oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_exact_still_passes(self):
        oracle = runpy.run_path(str(ORACLE))
        oracle["trace_judge"](self.trace_stream(), {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_other_smoke_cells_keep_the_exact_gate(self):
        # Pid/cgroup scope: ambient is out of scope, so the burst
        # shape still fails every other smoke cell (and the default).
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=["pid_descendant_gaps"], gaps=36)
        for cell in ("trace-pid", "trace-cgroup", "mt-trace", None):
            with self.subTest(cell=cell):
                with self.assertRaisesRegex(oracle["EvidenceError"],
                                            "trace lossy or unknown observation gap class"):
                    if cell is None:
                        oracle["trace_judge"](stream, {"C_Digest": 2})
                    else:
                        oracle["trace_judge"](stream, {"C_Digest": 2}, cell=cell)

    def test_trace_judge_mt_system_trace_refuses_loss_beside_ambient(self):
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=["pid_descendant_gaps"], gaps=36,
                                           extra={"event_loss": 1})
        with self.assertRaisesRegex(oracle["EvidenceError"], "trace loss or unknown event_loss"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_count_mismatch_beside_ambient(self):
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=["pid_descendant_gaps"], gaps=36)
        with self.assertRaisesRegex(oracle["EvidenceError"], "trace per-function lines differ"):
            oracle["trace_judge"](stream, {"C_Digest": 3}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_a_midflight_skip(self):
        # The exit row also projects the engine's live stale-deferral
        # mark, so it proves no exit and never joins the ambient arm.
        assert_live_deferral_still_folds()
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=["skipped", "pid_descendant_gaps"],
                                           gaps=36, skipped=[producer_exit_row()])
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_another_cause(self):
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=["pid_descendant_gaps", "multi_rebuild_gaps"],
                                           gaps=36)
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_an_admitted_gap(self):
        # An admitted member could be the workload itself: possible
        # real loss, never ambient.
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=["pid_descendant_gaps"], gaps=36, admitted=1)
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_cause_count_mismatches(self):
        oracle = runpy.run_path(str(ORACLE))
        named = oracle["DISCLOSABLE_DISCOVERY_SKIP"]
        shapes = [
            {"causes": ["pid_descendant_gaps"], "gaps": 0},
            {"causes": ["skipped", "pid_descendant_gaps"], "gaps": 36, "skipped": []},
            {"causes": ["skipped"], "gaps": 0, "skipped": []},
            {"causes": ["pid_descendant_gaps"], "gaps": 36, "skipped": [named]},
            {"causes": ["skipped"], "gaps": 36, "skipped": [named]},
        ]
        for shape in shapes:
            with self.subTest(shape=shape):
                with self.assertRaisesRegex(oracle["EvidenceError"],
                                            "trace lossy or unknown observation gap class"):
                    oracle["trace_judge"](self.trace_ambient_stream(**shape),
                                          {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_a_nonempty_modules_skipped(self):
        # A skipped module beside ambient gaps is possible real loss,
        # never ambient noise. Kills the modules_skipped guard mutant.
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(
            causes=["pid_descendant_gaps"], gaps=36,
            modules_skipped=[{"name": "/lib/libx.so", "reason": "skipped"}])
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_duplicate_causes(self):
        # A duplicated cause is a malformed observation, never an
        # ambient shape. Kills the dedup guard mutant.
        oracle = runpy.run_path(str(ORACLE))
        named = oracle["DISCLOSABLE_DISCOVERY_SKIP"]
        shapes = [
            {"causes": ["pid_descendant_gaps", "pid_descendant_gaps"], "gaps": 36},
            {"causes": ["skipped", "skipped"], "gaps": 0, "skipped": [named]},
        ]
        for shape in shapes:
            with self.subTest(shape=shape):
                with self.assertRaisesRegex(oracle["EvidenceError"],
                                            "trace lossy or unknown observation gap class"):
                    oracle["trace_judge"](self.trace_ambient_stream(**shape),
                                          {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_exact_status_with_ambient_causes(self):
        # An "exact" status beside ambient causes is contradictory:
        # neither the exact arm (empty causes) nor the ambient arm
        # (lossy status) admits it. Kills the status guard mutant.
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(
            causes=["pid_descendant_gaps"], gaps=36,
            extra={"gap_classes": {"observation": {"status": "exact",
                                                  "causes": ["pid_descendant_gaps"]}}})
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_empty_causes_with_lossy_status(self):
        # A lossy observation with no cause names nothing: unknown,
        # never ambient. Kills the nonempty-causes guard mutant.
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=[], gaps=0)
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_non_list_causes(self):
        # The producer emits a JSON array; a JSON object in the same
        # position behaves identically downstream (key membership,
        # key set), so only the type guard refuses it. Kills the
        # causes-type guard mutant. (`extra` bypasses the helper's
        # list coercion; a tuple would not survive the JSON
        # round-trip, so the twin uses an object.)
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(
            causes=["pid_descendant_gaps"], gaps=36,
            extra={"gap_classes": {"observation": {"status": "lossy",
                                                  "causes": {"pid_descendant_gaps": 1}}}})
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_non_list_skipped(self):
        # An empty string iterates zero rows, so `all(...)` passes
        # vacuously downstream; only the type guard refuses it.
        # Kills the skipped-type guard mutant.
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(
            causes=["pid_descendant_gaps"], gaps=36, extra={"skipped": ""})
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_a_bool_gap_count(self):
        # `True` compares greater than 0 but is not a gap count.
        # Kills the gaps-type inner guard mutant.
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=["pid_descendant_gaps"], gaps=True)
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_a_float_admitted_count(self):
        # `0.0` equals 0 but is not an admitted count. Kills the
        # admitted-type inner guard mutant.
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(
            causes=["pid_descendant_gaps"], gaps=36, admitted=0.0)
        with self.assertRaisesRegex(oracle["EvidenceError"],
                                    "trace lossy or unknown observation gap class"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_a_non_ambient_terminal(self):
        oracle = runpy.run_path(str(ORACLE))
        for terminal in (("COMPLETE", "clean_proven"), ("PARTIAL", "attribution_only")):
            with self.subTest(terminal=terminal):
                stream = self.trace_ambient_stream(causes=["pid_descendant_gaps"], gaps=36,
                                                   terminal=terminal)
                with self.assertRaisesRegex(oracle["EvidenceError"],
                                            "trace ambient terminal is not PARTIAL/concrete_gap"):
                    oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    def test_trace_judge_mt_system_trace_refuses_an_unproven_drain_beside_ambient(self):
        oracle = runpy.run_path(str(ORACLE))
        stream = self.trace_ambient_stream(causes=["pid_descendant_gaps"], gaps=36,
                                           extra={"drain_proven": False})
        with self.assertRaisesRegex(oracle["EvidenceError"], "trace drain unproven"):
            oracle["trace_judge"](stream, {"C_Digest": 2}, cell="mt-system-trace")

    @staticmethod
    def trace_mt_stream(evidence_update, *, calls):
        # A trace stream whose per-function lines match the synthetic
        # mt-system ledger (calls attempts per MT function), for
        # judge-level smoke tests through the subprocess entrypoint.
        lines = []
        for index, name in enumerate(MT_NAMES):
            lines += ["00:00:01.%06d pid 7 tid 7 %s -> CKR_OK 3.0us" % (index * calls + call, name)
                      for call in range(calls)]
        total = len(lines)
        evidence = {key: 0 for key in runpy.run_path(str(ORACLE))["LOSS_COUNTERS"]}
        evidence.update({
            "coverage_retired_slots": 0,
            "gap_classes": {"observation": {"status": "exact", "causes": []}},
            "skipped": [], "modules_skipped": [],
            "pid_descendant_gaps": 0, "pid_descendant_gaps_admitted": 0,
            "drain_proven": True, "final_drain": True,
            "completeness": "COMPLETE", "verdict_detail": "clean_proven",
            "trace_truncated": False, "semantic_capture_failures": 0})
        evidence.update(evidence_update or {})
        counts = {"stats_entered": total, "stats_returned": total, "raw_calls": total}
        return "\n".join(["CAPTURE privacy=allowlisted", *lines,
                          "COUNT_EVIDENCE " + json.dumps(counts),
                          "EVIDENCE " + json.dumps(evidence)]) + "\n"

    def run_case_mt_system_trace(self, mutate=None, *, want=2, calls=2):
        _report, ledger, receipt = inputs_mt_system(calls=calls)
        receipt["cell"] = "mt-system-trace"
        evidence_update = {}
        if mutate:
            mutate(evidence_update)
        stream = self.trace_mt_stream(evidence_update, calls=calls)
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            report_path = tmp / "report"
            report_path.write_text(stream)
            receipt_path = tmp / "receipt"
            receipt_path.write_text(json.dumps(receipt))
            ledger_path = tmp / "ledger"
            ledger_path.write_text("\n".join(ledger) + "\n")
            args = [sys.executable, "-I", str(ORACLE), "--cell", "mt-system-trace",
                    "--report", str(report_path), "--ledger", str(ledger_path),
                    "--receipt", str(receipt_path)]
            proc = subprocess.run(args, capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, want, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["cell"], "mt-system-trace")
        self.assertEqual(result["pass"], want == 0)
        return result

    def test_mt_system_trace_exact_is_nonqualifying(self):
        result = self.run_case_mt_system_trace()
        self.assertEqual(result["qualification"], "nonqualifying")

    def test_mt_system_trace_ambient_burst_is_nonqualifying(self):
        # End to end: the diagnosis iter-9 shape judges (rc=2,
        # nonqualifying) instead of failing (rc=1). Smoke never
        # passes, with or without ambient noise.
        oracle = runpy.run_path(str(ORACLE))
        named = oracle["DISCLOSABLE_DISCOVERY_SKIP"]
        for causes, gaps, skipped in ((["pid_descendant_gaps"], 36, []),
                                      (["skipped", "pid_descendant_gaps"], 70, [named]),
                                      (["skipped"], 0, [named])):
            with self.subTest(causes=causes, gaps=gaps):
                def mutate(evidence_update, causes=causes, gaps=gaps, skipped=skipped):
                    evidence_update.update({
                        "gap_classes": {"observation": {"status": "lossy",
                                                       "causes": causes}},
                        "skipped": skipped,
                        "pid_descendant_gaps": gaps,
                        "completeness": "PARTIAL", "verdict_detail": "concrete_gap",
                    })
                result = self.run_case_mt_system_trace(mutate)
                self.assertEqual(result["qualification"], "nonqualifying")

    def test_mt_system_trace_loss_still_fails(self):
        result = self.run_case_mt_system_trace(
            lambda evidence_update: evidence_update.update({"event_loss": 1}), want=1)
        self.assertEqual(result["qualification"], "failed")

    def test_mt_system_qualifying_cell_still_fails_a_burst_without_a_skip(self):
        # Non-widening pin: the qualifying twin still fails the
        # multi-gap lone shape strict (only its lone ==1 arm passes),
        # so the smoke arm widens no pass.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 36
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, cell="mt-system")
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_exact_with_noise_passes_when_allowed(self):
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")
        self.assertIn("disclosed runner noise", result["detail"])
        self.assertIn("pid_descendant_gaps=1", result["detail"])

    def test_exact_with_other_class_fails_when_allowed(self):
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps", "multi_rebuild_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        self.run_case(mutate, cell="system", allow_pid_descendant_gaps=True, want=1)

    def test_count_mismatch_with_noise_fails_when_allowed(self):
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["functions"][0]["calls"] = 499
        self.run_case(mutate, cell="system", allow_pid_descendant_gaps=True, want=1)

    def test_lone_gap_passes_on_system_in_strict_mode(self):
        # Wave-1 ruling 2026-11-12 (supersedes the former strict
        # lone-gap pin test_noise_fails_in_strict_mode for the system
        # cell): quiet VNG guests disclose exactly
        # the ambient descendant exit with no skip (60906ccca stopped
        # filing the bogus B4 window gap, and the exit itself predates
        # wave 1 on every leg). Strict system scope accepts the
        # disclosed ambient gap with exact owned counts; any other
        # class still fails. Shape mirrors wave1-early run 43212507781
        # (lossy [pid_descendant_gaps], gaps=1, skipped=[]).
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("pid_descendant_gaps=1", result["detail"])
        self.assertIn("discovery_skips=0", result["detail"])

    def test_lone_gap_with_other_class_fails_in_strict_mode(self):
        # The wave-1 lone-gap arm stays narrow: a descendant gap
        # bundled with any other observation class still fails strict.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps", "multi_rebuild_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        self.run_case(mutate, cell="system", want=1)

    def test_lone_gap_with_skip_is_not_lone_in_strict_mode(self):
        # A descendant gap bundled with a skip is the ambient shape,
        # not the lone shape: the ambient arm (not the lone arm)
        # judges it, so a non-disclosable skip still fails strict.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "something else"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        self.run_case(mutate, cell="system", want=1)

    def test_lone_gap_with_two_gaps_fails_in_strict_mode(self):
        # The wave-1 lone-gap ceiling is exactly one disclosed
        # descendant gap: two ambient exits are not a lone gap and
        # still fail strict, with exact owned counts otherwise.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_lone_gap_with_unknown_status_fails_in_strict_mode(self):
        # Only the disclosed lossy lone class qualifies: an unknown
        # observation status with the same gap count still fails.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "unknown", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_lone_gap_with_count_mismatch_fails_in_strict_mode(self):
        # The lone arm never waives exact owned counts: one
        # disclosed gap with a 499/500 deficit still fails strict.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["functions"][0]["calls"] = 499
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("owned target count differs", result["detail"])

    def test_lone_gap_with_solo_other_gap_fails_in_strict_mode(self):
        # Any other gap kind alone is not the lone descendant gap:
        # a solo multi_rebuild_gaps disclosure still fails strict.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 0
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["multi_rebuild_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_lone_gap_with_modules_skipped_fails_in_strict_mode(self):
        # The lone arm requires no skipped modules: one disclosed
        # descendant gap bundled with a skipped module still fails
        # strict at the gap gate, with exact owned counts otherwise.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["modules_skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_lone_gap_with_bool_count_fails_at_gap_gate_in_strict_mode(self):
        # The lone count gate states the full invariant: a boolean
        # True gap count (True == 1 in Python) fails at the gap gate
        # instead of leaking through to the terminal uint check.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = True
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_lone_gap_passes_on_mt_system_in_strict_mode(self):
        # Fix2 twin of the system lone-gap pass: mt-system carries
        # the same exactly-one-gap ceiling with exact owned counts.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("pid_descendant_gaps=1", result["detail"])
        self.assertIn("discovery_skips=0", result["detail"])

    def test_lone_gap_with_two_gaps_fails_on_mt_system_in_strict_mode(self):
        # The mt-system ceiling is exactly one, never nonzero: two
        # descendant gaps still fail strict, with exact counts.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_lone_gap_with_unknown_status_fails_on_mt_system_in_strict_mode(self):
        # Only the disclosed lossy lone class qualifies on
        # mt-system: an unknown status with one gap still fails.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "unknown", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_lone_gap_with_count_mismatch_fails_on_mt_system_in_strict_mode(self):
        # The mt-system lone arm never waives exact owned counts:
        # one disclosed gap with a 39/40 deficit still fails.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["functions"][0]["calls"] = 39
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("owned target count differs", result["detail"])

    def test_lone_gap_with_solo_other_gap_fails_on_mt_system_in_strict_mode(self):
        # Zero descendant gaps with a solo other gap kind is not
        # the lone descendant gap on mt-system either.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 0
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["multi_rebuild_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_lone_gap_with_modules_skipped_fails_on_mt_system_in_strict_mode(self):
        # Mt-system twin of the system modules-skipped pin: one
        # disclosed descendant gap bundled with a skipped module
        # still fails strict at the gap gate, with exact counts.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["modules_skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_lone_gap_with_other_class_fails_on_mt_system_in_strict_mode(self):
        # Mt-system twin of the system bundled-class pin: the lone
        # arm stays narrow, so a descendant gap bundled with any
        # other observation class still fails strict.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps", "multi_rebuild_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_deferral_mix_fails_in_strict_mode(self):
        # Exit-ambient lane 2026-11-21 (v0.8.0 flakes), narrowed: a
        # named exit covers only exit rows. The generic
        # discovery-unavailable row also projects dropped inventory
        # passes and held-back admissions (src/render.rs
        # capture_skipped_out, pinned by
        # render::dropped_pass_gaps_project_to_a_schema_reason), which
        # are indistinguishable from tick-quantum deferrals at the
        # public boundary — so any generic companion to an exit row
        # stays red even with exact owned counts and zero loss. Shape
        # mirrors the local counter-counts-system reproduction (lossy
        # [skipped], 3 exits + 2 generics, all functions exact).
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
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_multiskip_bound_ambient_extra_passes_on_mt_system(self):
        # Multi-skip ruling (bound form): the cell keeps exact counts
        # for the processes the test spawns, so the first skip is the
        # test-attributable share and every further closed deferral
        # must fit inside the ambient processes the harness census
        # observed alive before the workload started. Two closed
        # skips with five ambient processes qualify (the four
        # baselined workload children are excluded, not counted);
        # the detail names the bound.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, census=ambient_census(5))
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("multi_skip_bound extra=1 ambient=5", result["detail"])

    def test_multiskip_bound_workload_children_are_not_ambient(self):
        # Killing twin: the harness baselines the workload's own four
        # children (forked before READY), but they are never ambient:
        # ambient means alive before the workload started. With zero
        # genuine ambient processes, a second skip still fails strict
        # even though four workload children sit in the baseline. A
        # bound that counts the children passes this cell and fails
        # this twin.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, census=ambient_census(0))
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        self.assertIn("(fact e)", result["detail"])

    def test_multiskip_bound_duplicate_baseline_row_fails_closed(self):
        # Anti-inflation: the baseline is a snapshot with one row per
        # live pid, so a repeated row is corruption and the census
        # proves no bound. Counting the repeat would admit the extra
        # skip; failing closed refuses it.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = ambient_census(2) + json.dumps(
            {"type": "baseline", "pid": 1000, "ppid": 1, "pgrp": 1000,
             "session": 1000, "flags": 0, "starttime": 2}) + "\n"
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_multiskip_bound_negative_pid_refuses(self):
        # Malformed-shape twin: the producer never emits a negative
        # pid. The row sits in a legal position with a pre-root
        # starttime, so a bound that counts untyped rows admits the
        # extra skip; the strict parser refuses the whole census and
        # strict rules fail the cell.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = with_extra_row(
            ambient_census(0),
            '{"type": "baseline", "pid": -5, "ppid": 1, "pgrp": 5, '
            '"session": 5, "flags": 0, "starttime": 5}')
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        self.assertIn("(fact b)", result["detail"])

    def test_multiskip_bound_zero_pid_refuses(self):
        # Malformed-shape twin: pid zero is never a live process.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = with_extra_row(
            ambient_census(0),
            '{"type": "baseline", "pid": 0, "ppid": 1, "pgrp": 0, '
            '"session": 0, "flags": 0, "starttime": 5}')
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_multiskip_bound_negative_starttime_refuses(self):
        # Malformed-shape twin: starttimes are jiffies since boot,
        # never negative. A negative starttime predates every root,
        # so an untyped bound always counts it.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = with_extra_row(
            ambient_census(0),
            '{"type": "baseline", "pid": 1000, "ppid": 1, "pgrp": 1000, '
            '"session": 1000, "flags": 0, "starttime": -3}')
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_multiskip_bound_negative_flags_refuses(self):
        # Malformed-shape twin: flags come from /proc stat, never
        # negative. -2**22 keeps the kthread bit clear, so an
        # untyped bound counts the row.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = with_extra_row(
            ambient_census(0),
            '{"type": "baseline", "pid": 1000, "ppid": 1, "pgrp": 1000, '
            '"session": 1000, "flags": -4194304, "starttime": 5}')
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_multiskip_bound_duplicate_key_refuses(self):
        # Malformed-shape twin: a baseline object repeating a key is
        # corrupt. Plain JSON parsing silently keeps one winner and
        # the bound counts it; the strict parser refuses the row.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = with_extra_row(
            ambient_census(0),
            '{"type": "baseline", "pid": 1000, "pid": 1001, "ppid": 1, '
            '"pgrp": 1000, "session": 1000, "flags": 0, "starttime": 5}')
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_multiskip_bound_incomplete_row_refuses(self):
        # Pin: a baseline row missing starttime proves nothing and
        # refuses (this already held; the twin locks the incomplete
        # clause of the strict contract).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = with_extra_row(
            ambient_census(0),
            '{"type": "baseline", "pid": 1000, "ppid": 1, "pgrp": 1000, '
            '"session": 1000, "flags": 0}')
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_multiskip_bound_structural_corruption_refuses(self):
        # One strict pass judges every row: each structural
        # corruption below refuses the whole census (hence the
        # cell), and each pins its parser branch. The base census
        # would otherwise pass (ambient=5, extra=1).
        base = ambient_census(5)
        header = json.dumps({"type": "header", "schema": "p11scope/system-cell-census/v1",
                             "workload_pid": 123, "poll_ms": 5,
                             "census_start_mono_ns": 0})
        trailer = json.dumps({"type": "trailer", "census_stop_mono_ns": 30})
        marker = json.dumps({"type": "marker", "name": "capturing", "seen_mono_ns": 10})
        observer = json.dumps({"type": "observer", "pid": 456})
        harness = json.dumps({"type": "harness", "pid": 789})
        swapped = base.replace('"capturing", "seen_mono_ns": 10',
                               '"capturing", "seen_mono_ns": 21')
        cases = {
            "duplicate-header": base + header + "\n",
            "duplicate-trailer": base + trailer + "\n" + trailer + "\n",
            "duplicate-marker": base + marker + "\n",
            "unordered-markers": swapped,
            "unknown-row-type": base + '{"type": "frobnicate"}\n',
            "second-observer": base + observer + "\n" + observer + "\n",
            "second-harness": base + harness + "\n" + harness + "\n",
            "exit-bad-pid": base + json.dumps(
                {"type": "exit", "pid": -7, "starttime": 9,
                 "birth_seen_mono_ns": None,
                 "exit_seen_mono_ns": 25}) + "\n",
            "birth-bad-seen": base + json.dumps(
                {"type": "birth", "pid": 3000, "ppid": 1, "pgrp": 3000,
                 "session": 3000, "flags": 0, "starttime": 12,
                 "seen_mono_ns": "soon"}) + "\n",
            "ephemeral-bad-pid": base + json.dumps(
                {"type": "ephemeral", "pid": -1, "seen_mono_ns": 15}) + "\n",
            "marker-bad-name": base + json.dumps(
                {"type": "marker", "name": "midway", "seen_mono_ns": 15}) + "\n",
            "trailer-bad-stop": base + json.dumps(
                {"type": "trailer", "census_stop_mono_ns": -1}) + "\n",
        }

        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        for name, census in cases.items():
            with self.subTest(name):
                result = self.run_case_mt_system(mutate, want=1, census=census)
                self.assertIn("lossy or unknown observation gap class",
                              result["detail"])

    def test_multiskip_bound_pid_above_producer_ceiling_refuses(self):
        # Fact-(b) twin: the producer names pids 1..2**30 only, so a
        # baseline row above the ceiling is impossible evidence. An
        # untyped bound counts it and passes; the allowlist refuses
        # naming fact (b).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = with_extra_row(
            ambient_census(0),
            '{"type": "baseline", "pid": 1073741825, "ppid": 1, "pgrp": 7, '
            '"session": 7, "flags": 0, "starttime": 5}')
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        self.assertIn("(fact b)", result["detail"])

    def test_multiskip_bound_garbage_line_refuses(self):
        # Fact-(a) twin: a non-JSON census line proves no bound and
        # refuses naming fact (a).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = with_extra_row(ambient_census(0), "not json")
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        self.assertIn("(fact a)", result["detail"])

    def test_multiskip_bound_kthread_only_refuses(self):
        # Fact-(d) twin: a pre-root kernel thread is a valid census
        # member but never ambient, so it is excluded from the set;
        # with nothing admitted, the extra skip refuses (fact (e)).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        census = with_extra_row(
            ambient_census(0),
            '{"type": "baseline", "pid": 1000, "ppid": 2, "pgrp": 0, '
            '"session": 0, "flags": 2097152, "starttime": 5}')
        result = self.run_case_mt_system(mutate, want=1, census=census)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        self.assertIn("(fact e)", result["detail"])

    def test_multiskip_bound_extra_beyond_set_refuses(self):
        # Fact-(e) twin: two extra skips over a one-member ambient
        # set refuse naming fact (e).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, census=ambient_census(1))
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        self.assertIn("(fact e)", result["detail"])

    def test_multiskip_bound_relaxed_never_parses_the_census(self):
        # Strict-only pin: under the relaxed flag the skip-family arm
        # discloses multi closed skips without consulting the census,
        # so even a garbage census passes and no allowlist fact is
        # named. Removing the not-relaxed gate raises here instead.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(
            mutate, census=with_extra_row(ambient_census(0), "not json"),
            allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"],
                         "owned-provider-counts-with-runner-noise")
        self.assertNotIn("(fact ", result["detail"])

    def test_census_domain_table_matches_producer(self):
        mod = oracle_module()
        table = mod["CENSUS_FIELD_DOMAINS"]
        # Fact letters: b exactly for process-id fields.
        for (kind, field), (_spec, fact) in table.items():
            with self.subTest(field="%s.%s" % (kind, field)):
                want = ("b" if field in ("pid", "ppid", "pgrp", "session",
                                         "workload_pid") else "a")
                self.assertEqual(fact, want)
        # Load-bearing literals, pinned independently of the table.
        self.assertEqual(mod["CENSUS_PID_MAX"], 1073741824)
        self.assertEqual(table["header", "poll_ms"][0], ("range", 1, 1000))
        self.assertEqual(table["baseline", "pid"][0], ("range", 1, 1073741824))
        # The whole table, pinned literally: the refusal test derives
        # violations from the table, so only this equality catches a
        # loosened envelope or a dropped entry. Legit domain changes
        # update both sides together with producer evidence.
        ceil = 1073741824
        mono = ("range", 0, 2**64 - 1)
        kinds = frozenset({
            "header", "baseline", "birth", "ephemeral", "exit", "marker",
            "trailer", "observer", "harness"})
        identity = [("pid", ("range", 1, ceil), "b"),
                    ("ppid", ("cond", 0, ceil), "b"),
                    ("pgrp", ("cond", 0, ceil), "b"),
                    ("session", ("cond", 0, ceil), "b"),
                    ("flags", mono, "a"),
                    ("starttime", mono, "a")]
        want = {("*", "type"): (("enum", kinds), "a"),
                ("header", "schema"): (
                    ("enum", frozenset({"p11scope/system-cell-census/v1"})), "a"),
                ("header", "workload_pid"): (("range", 1, ceil), "b"),
                ("header", "poll_ms"): (("range", 1, 1000), "a"),
                ("header", "census_start_mono_ns"): (mono, "a"),
                ("birth", "seen_mono_ns"): (mono, "a"),
                ("ephemeral", "pid"): (("range", 1, ceil), "b"),
                ("ephemeral", "seen_mono_ns"): (mono, "a"),
                ("exit", "pid"): (("range", 1, ceil), "b"),
                ("exit", "starttime"): (mono, "a"),
                ("exit", "birth_seen_mono_ns"): (("nullor_range", 0, 2**64 - 1), "a"),
                ("exit", "exit_seen_mono_ns"): (mono, "a"),
                ("marker", "name"): (
                    ("enum", frozenset({"capturing", "settled"})), "a"),
                ("marker", "seen_mono_ns"): (mono, "a"),
                ("trailer", "census_stop_mono_ns"): (mono, "a"),
                ("observer", "pid"): (("range", 1, ceil), "b"),
                ("harness", "pid"): (("range", 1, ceil), "b")}
        for kind in ("baseline", "birth"):
            for field, spec, fact in identity:
                want[(kind, field)] = (spec, fact)
        self.assertEqual(table, want)
        # Completeness: every producer-emitted field is tabled (the
        # per-row "type" dispatches through the shared ("*", "type")
        # entry), plus the harness-appended observer/harness records
        # (qualify-public-cli.sh appends them after the daemon stops).
        for kind, field in producer_emitted_fields():
            key = ("*", "type") if field == "type" else (kind, field)
            with self.subTest(field="%s.%s" % (kind, field)):
                self.assertIn(key, table)
        for key in (("observer", "pid"), ("harness", "pid")):
            self.assertIn(key, table)
        # Shared constants cannot drift from the producer.
        self.assertEqual(producer_pid_ceiling(), mod["CENSUS_PID_MAX"])
        self.assertEqual(producer_schema(), mod["CENSUS_SCHEMA"])

    def test_out_of_domain_values_refuse(self):
        mod = oracle_module()
        table = mod["CENSUS_FIELD_DOMAINS"]
        base = ambient_census(5)
        for (kind, field), (spec, fact) in table.items():
            if spec[0] == "enum":
                self.assertNotIn("bogus", spec[1])
            for case, value in domain_violations(spec):
                with self.subTest(field="%s.%s/%s" % (kind, field, case)):
                    census = domain_census(base, kind, field, value)
                    result = self.run_case_mt_system(
                        multiskip_two_closed_mutate, want=1, census=census)
                    self.assertIn("lossy or unknown observation gap class",
                                  result["detail"])
                    self.assertIn("(fact %s)" % fact, result["detail"])

    def test_multiskip_parser_reads_only_tabled_fields(self):
        mod = oracle_module()
        tabled = {field for (_kind, field) in mod["CENSUS_FIELD_DOMAINS"]}
        source = ORACLE.read_text(encoding="utf-8")
        tree = ast.parse(source)
        funcs = {node.name: node for node in ast.walk(tree)
                 if isinstance(node, ast.FunctionDef)}
        wanted = {"mt_system_multiskip_verdict", "census_row_fact",
                  "census_field_ok"}
        self.assertTrue(wanted <= set(funcs))
        literal_reads = set()
        for name in wanted:
            for sub in ast.walk(funcs[name]):
                if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
                        and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "row"):
                    self.assertEqual(sub.func.attr, "get")
                    arg = sub.args[0]
                    if isinstance(arg, ast.Constant):
                        literal_reads.add(arg.value)
                    else:
                        self.assertEqual(getattr(arg, "id", None), "field")
                elif (isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name)
                        and sub.value.id == "row"):
                    self.assertIsInstance(sub.slice, ast.Constant)
                    literal_reads.add(sub.slice.value)
                elif isinstance(sub, ast.Compare):
                    parts = [sub.left, *sub.comparators]
                    if any(isinstance(part, ast.Name) and part.id == "row"
                           for part in parts):
                        for other in parts:
                            if isinstance(other, ast.Name) and other.id == "row":
                                continue
                            if isinstance(other, ast.Constant):
                                literal_reads.add(other.value)
                            else:
                                self.assertEqual(getattr(other, "id", None), "field")
                elif (isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name)
                        and sub.value.id == "row" and sub.attr != "get"):
                    self.fail("unexpected row attribute read: %s" % sub.attr)
        self.assertEqual(literal_reads - tabled, set())
        # The dynamic reads above all use the table loop variable; pin
        # the loop itself so it cannot be rebound silently.
        loops = [node for node in ast.walk(funcs["census_row_fact"])
                 if isinstance(node, ast.For)]
        self.assertTrue(any("CENSUS_FIELD_DOMAINS" in ast.dump(node.iter)
                            and "'field'" in ast.dump(node.target) for node in loops))

    def test_multiskip_bound_late_foreign_is_not_ambient(self):
        # The ruling's second clause: any process born after the
        # workload started is never ambient, even a foreign one. One
        # late foreign row plus zero pre-existing ambient leaves no
        # room for a second skip.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, census=ambient_census(0, late=1))
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_multiskip_bound_unclosed_reason_fails_on_mt_system(self):
        # The bound admits the closed deferral family only: a
        # mid-flight companion never qualifies, however roomy the
        # ambient set is.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "process exited mid-flight"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1, census=ambient_census(5))
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        self.assertIn("(fact f)", result["detail"])

    def test_multiskip_bound_ambient_extra_passes_on_mt_system_metrics(self):
        # Metrics twin of the bound positive: the metrics lane reads
        # the same baseline bound (its harness census starts with the
        # cell, like the profile lane's).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, census=ambient_census(5),
                                         cell="mt-system-metrics")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("multi_skip_bound extra=1 ambient=5", result["detail"])

    def test_exit_ambient_with_single_exit_fails_on_system_in_strict_mode(self):
        # An exit excuse requires proof the process actually exited.
        # The public exit row also projects the engine's live
        # stale-deferral mark (filed for a still-live process with the
        # view retained), so a lone row with exact counts and zero
        # loss is ambiguous — a live deferral, not a proven exit —
        # and the oracle rejects it fail-closed at the gap gate. The
        # row under test comes from the producer's own constants and
        # the fold assertion above proves the live mark still maps to
        # it. Control: test_lone_gap_passes_on_system_in_strict_mode
        # keeps the proven-exit positive (gaps=1, no skips) with the
        # same exact counts.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_other_reason_fails_in_strict_mode(self):
        # The exit arm names exactly two finite reasons: a mid-flight
        # exit bundled with any other skip reason still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "process exited mid-flight"},
                {"name": "discovery subject", "reason": "something else"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_pure_multi_deferral_fails_in_strict_mode(self):
        # The exit arm's `any(exit)` conjunct keeps a pure
        # multi-deferral shape failing strict: ok_quiet covers exactly
        # one deferral, so two bare deferrals with no exit row are not
        # the exit-ambient shape and still fail.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_other_class_fails_in_strict_mode(self):
        # Exit skips bundled with any further observation class are
        # not the exit-ambient shape: a descendant gap alongside still
        # fails strict (the ambient arm needs all-disclosable skips).
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "process exited mid-flight"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_count_mismatch_fails_in_strict_mode(self):
        # Exit-only skips with a 499/500 deficit still fail strict —
        # at the gap gate, since no arm qualifies the ambiguous exit
        # row even with exact counts (the deficit never reaches the
        # count check).
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [dict(exit_row), dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["functions"][0]["calls"] = 499
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_deferral_mix_fails_when_allowed(self):
        # Relaxed twin of the strict mixed rejection: the hosted host
        # leg runs `system` with --allow-pid-descendant-gaps, but the
        # flag discloses runner noise, never an unrelated generic
        # discovery row beside a named exit — the mixed shape stays
        # red at the gap gate in relaxed mode too.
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
        result = self.run_case(mutate, cell="system",
                               allow_pid_descendant_gaps=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_single_exit_fails_on_system_when_allowed(self):
        # Relaxed twin of the strict single-row rejection: the flag
        # discloses runner noise, never an unproven exit row — the
        # lone ambiguous row stays red at the gap gate in relaxed
        # mode too.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system",
                               allow_pid_descendant_gaps=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_multi_exit_fails_on_system_in_strict_mode(self):
        # A live deferral counted alongside genuine exits: the
        # producer's live stale-deferral projection is row-identical
        # to a true exit row, so the oracle cannot tell which rows
        # are proven exits and the exit count is unsound. An
        # all-exit list with exact counts and zero loss still fails
        # strict at the gap gate — counting more rows never proves
        # any of them.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [dict(exit_row), dict(exit_row),
                                        dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_multi_exit_fails_on_system_when_allowed(self):
        # Relaxed twin of the multi-exit rejection: an all-exit list
        # under the flag stays red at the gap gate, exactly like the
        # strict multi-exit shape.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [dict(exit_row), dict(exit_row),
                                        dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system",
                               allow_pid_descendant_gaps=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_single_exit_fails_on_cgroup_in_strict_mode(self):
        # Cgroup twin of the strict single-row rejection: a lone
        # ambiguous exit row on profile-cgroup stays red at the gap
        # gate, exactly like the system-scope row.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["capture"]["scope"] = "cgroup"
            r["scope"] = "cgroup"
            d["evidence"]["attach_backend"]["scope_filter"] = None
            d["evidence"]["skipped"] = [dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="profile-cgroup", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_deferral_mix_fails_on_cgroup_in_strict_mode(self):
        # Cgroup twin of the strict mixed rejection: a named exit
        # beside a generic discovery row on profile-cgroup stays red
        # at the gap gate, exactly like the system-scope mix.
        def mutate(d, l, r):
            d["capture"]["scope"] = "cgroup"
            r["scope"] = "cgroup"
            d["evidence"]["attach_backend"]["scope_filter"] = None
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "process exited mid-flight"},
                {"name": "discovery subject", "reason": "discovery unavailable"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="profile-cgroup", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_other_reason_fails_on_system_when_allowed(self):
        # Relaxed twin of the strict other-reason rejection: the exit
        # arm names exactly the finite exit reason, so a mid-flight
        # exit bundled with any other skip reason still fails relaxed.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "process exited mid-flight"},
                {"name": "discovery subject", "reason": "something else"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system",
                               allow_pid_descendant_gaps=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_exit_ambient_with_other_class_fails_on_system_when_allowed(self):
        # Relaxed twin of the strict other-class rejection: an exit
        # skip bundled with a descendant gap still fails relaxed (the
        # relaxed gap cause never joins a skip row outside the ruled
        # mt-system family).
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "process exited mid-flight"},
            ]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system",
                               allow_pid_descendant_gaps=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_loader_quiet_passes_on_mt_system_in_strict_mode(self):
        # K1 (v0.8.0 integration): a short-lived workload view recorded
        # unbound (loader arming raced its exit) with no loader hits and
        # exact owned counts. Strict accepts the disclosed transient gap
        # with the lone named discovery skip; any other class still fails.
        # Shape mirrors v7.3.1 run 44081691677 (lossy
        # [skipped, loader_discovery], 1 skip, unavailable=1, hits=0).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "loader_discovery"]}
            d["evidence"]["loader_discovery"]["strategies"]["unavailable"] = 1
            d["evidence"]["loader_discovery"]["dlopen_timing"]["none"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("pid_descendant_gaps=0", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_loader_quiet_with_two_unbound_fails_on_mt_system_in_strict_mode(self):
        # The loader-quiet ceiling is exactly one unbound context: two
        # unavailable strategies still fail strict, with exact counts.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "loader_discovery"]}
            d["evidence"]["loader_discovery"]["strategies"]["unavailable"] = 2
            d["evidence"]["loader_discovery"]["dlopen_timing"]["none"] = 2
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_loader_quiet_with_hits_fails_on_mt_system_in_strict_mode(self):
        # A loader gap with observed hits is not quiet: loads happened
        # while a view was unbound, so the gap could hide calls and
        # still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "loader_discovery"]}
            d["evidence"]["loader_discovery"]["strategies"]["unavailable"] = 1
            d["evidence"]["loader_discovery"]["dlopen_timing"]["none"] = 1
            d["evidence"]["loader_discovery"]["hits"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_loader_quiet_with_other_class_fails_on_mt_system_in_strict_mode(self):
        # The loader-quiet arm stays narrow: the transient gap bundled
        # with any other observation class still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy",
                "causes": ["skipped", "loader_discovery", "multi_rebuild_gaps"]}
            d["evidence"]["loader_discovery"]["strategies"]["unavailable"] = 1
            d["evidence"]["loader_discovery"]["dlopen_timing"]["none"] = 1
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_loader_quiet_with_count_mismatch_fails_on_mt_system_in_strict_mode(self):
        # The loader arm never waives exact owned counts: the disclosed
        # gap with a 39/40 deficit still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "loader_discovery"]}
            d["evidence"]["loader_discovery"]["strategies"]["unavailable"] = 1
            d["evidence"]["loader_discovery"]["dlopen_timing"]["none"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["functions"][0]["calls"] = 39
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("owned target count differs", result["detail"])

    def test_coverage_retired_fails_on_mt_system_in_strict_mode(self):
        # v0.7.2 retire-window lane (audits F1, H1): the product no longer
        # files R1 for a proof-backed exit with zero remaining mappers, so
        # mt-system must read exact again; every R1 arm is gone and this
        # once-accepted shape now fails at the gap gate.
        # Coverage-retired lane 2026-11-20 (controller ruling, 6g
        # round 2): mt-system's exited workload retires the
        # provider's full 68-slot cover with exact owned counts.
        # Shape mirrors privileged-tests run 44751181690 (lossy
        # [skipped, coverage_retired_slots], 1 fixed R1 skip,
        # slots=68, gaps=0).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_fails_on_mt_system_when_allowed(self):
        # v0.7.2 retire-window lane (audits F1, H1): the product no longer
        # files R1 for a proof-backed exit with zero remaining mappers, so
        # mt-system must read exact again; every R1 arm is gone and this
        # once-accepted shape now fails at the gap gate.
        # The R1 shape qualifies relaxed too: the hosted host leg
        # runs mt-system with the runner-noise flag, and the fixed
        # retirement disclosure is not runner noise.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_with_partial_slots_fails_on_mt_system(self):
        # The R1 pin is the full 68-slot provider cover: a partial
        # retirement count is a different phenomenon and still fails.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 67
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_with_other_class_fails_on_mt_system(self):
        # The R1 arm stays narrow: the retirement disclosure bundled
        # with any other observation class still fails.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy",
                "causes": ["skipped", "coverage_retired_slots", "multi_rebuild_gaps"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_with_wrong_skip_fails_on_mt_system(self):
        # Only the fixed R1 row discloses the retirement: the same
        # cause pair with any other skip reason still fails.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "something else"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_with_count_mismatch_fails_on_mt_system(self):
        # With the R1 arm removed (retire-window lane, audits F1/H1) the
        # disclosed retirement fails at the gap gate before the count
        # check; the 39/40 deficit stays a failure either way.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["functions"][0]["calls"] = 39
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_coverage_retired_on_system_fails_in_strict_mode(self):
        # The R1 disjunct is mt-system-only (only its workload exits
        # mid-capture): the same shape on the system cell still fails.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_with_runner_gap_fails_when_allowed(self):
        # v0.7.2 retire-window lane (audits F1, H1): the product no longer
        # files R1 for a proof-backed exit with zero remaining mappers, so
        # mt-system must read exact again; every R1 arm is gone and this
        # once-accepted shape now fails at the gap gate.
        # Relaxed composition: the fixed R1 disclosure plus one
        # already-ruled ambient descendant gap qualifies on the
        # flagged host leg with exact owned counts. Shape mirrors
        # run 44781310336 (lossy [skipped, coverage_retired_slots,
        # pid_descendant_gaps], 1 R1 skip, slots=68, gaps=1).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy",
                "causes": ["skipped", "coverage_retired_slots", "pid_descendant_gaps"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_with_two_runner_gaps_fails_when_allowed(self):
        # v0.7.2 retire-window lane (audits F1, H1): the product no longer
        # files R1 for a proof-backed exit with zero remaining mappers, so
        # mt-system must read exact again; every R1 arm is gone and this
        # once-accepted shape now fails at the gap gate.
        # Like every other relaxed runner-noise arm, any nonzero gap
        # count composes with the R1 disclosure on the flagged leg.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy",
                "causes": ["skipped", "coverage_retired_slots", "pid_descendant_gaps"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"]["pid_descendant_gaps"] = 2
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_with_runner_gap_fails_in_strict_mode(self):
        # Strict keeps the exact two-cause pin: a gap-plus-retirement
        # on an unflagged leg stays a new shape and still fails.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "counting coverage",
                "reason": "counting probes were retired mid-capture; "
                          "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy",
                "causes": ["skipped", "coverage_retired_slots", "pid_descendant_gaps"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_quiet_fails_in_strict_mode(self):
        # v0.7.2 retire-window lane (audits F1, H1): the product no longer
        # files R1 for a proof-backed exit with zero remaining mappers, so
        # mt-system must read exact again; every R1 arm is gone and this
        # once-accepted shape now fails at the gap gate.
        # Quiet composition: the fixed R1 disclosure plus the lone
        # quiet discovery skip qualifies strict with exact counts.
        # Shape mirrors run 44798792754 (v7.4-rc3: lossy [skipped,
        # coverage_retired_slots], [discovery, R1] skips, slots=68,
        # gaps=0).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_quiet_reversed_fails_in_strict_mode(self):
        # v0.7.2 retire-window lane (audits F1, H1): the product no longer
        # files R1 for a proof-backed exit with zero remaining mappers, so
        # mt-system must read exact again; every R1 arm is gone and this
        # once-accepted shape now fails at the gap gate.
        # Skip order is not load-bearing: the same pair in reverse
        # order qualifies strict too.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"},
                {"name": "discovery subject", "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_quiet_fails_when_allowed(self):
        # v0.7.2 retire-window lane (audits F1, H1): the product no longer
        # files R1 for a proof-backed exit with zero remaining mappers, so
        # mt-system must read exact again; every R1 arm is gone and this
        # once-accepted shape now fails at the gap gate.
        # The quiet composition qualifies relaxed too (the host twin
        # is the same shape).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_quiet_with_gap_fails(self):
        # A further descendant gap on top of the quiet composition
        # stays a new shape and still fails, strict and relaxed alike.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy",
                "causes": ["skipped", "coverage_retired_slots", "pid_descendant_gaps"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True,
                                         want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_quiet_with_count_mismatch_fails(self):
        # With the quiet R1 arm removed (retire-window lane) the disclosed
        # pair fails at the gap gate; the 39/40 deficit stays a failure.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"},
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["functions"][0]["calls"] = 39
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_coverage_retired_exit_fails_in_strict_mode(self):
        # The R1 composition inherits the exit row's ambiguity (fedora
        # host rep26 shape: lossy [skipped, coverage_retired_slots],
        # [R1, exit] skips in this order, slots=68, gaps=0, exact
        # counts): the folded row beside the fixed R1 disclosure
        # carries no exit proof, so the pair fails closed at the gap
        # gate with exact counts and zero loss.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"},
                dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_exit_reversed_fails_in_strict_mode(self):
        # Skip order is not load-bearing: the same pair in reverse
        # order fails strict too, at the gap gate.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                dict(exit_row),
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_exit_fails_when_allowed(self):
        # Relaxed twin of the R1 composition rejection: the flagged
        # host leg stays red at the gap gate, exactly like strict.
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"},
                dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True,
                                         want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_exit_with_sibling_reason_fails(self):
        # The exit composition names exactly one folded reason: the R1
        # row plus a sibling fold (scan-budget stop) stays a new shape
        # and still fails, strict and relaxed alike.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"},
                {"name": "discovery subject", "reason": "scan budget exhausted"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True,
                                         want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_exit_with_count_mismatch_fails(self):
        # The exit composition with a 39/40 deficit still fails — at
        # the gap gate, since no arm qualifies the ambiguous exit row
        # even with exact counts (the deficit never reaches the count
        # check).
        exit_row = producer_exit_row()
        assert_live_deferral_still_folds()
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"},
                dict(exit_row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["functions"][0]["calls"] = 39
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_exit_with_partial_slots_fails(self):
        # The exit composition pins the full 68-slot provider cover
        # exactly like the lone-R1 arm: the same healthy ledger and
        # receipt with slots 67 stays a new shape and still fails at
        # the gap gate, strict and relaxed alike.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"},
                {"name": "discovery subject", "reason": "process exited mid-flight"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "coverage_retired_slots"]}
            d["evidence"]["coverage_retired_slots"] = 67
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True,
                                         want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_coverage_retired_exit_with_gap_fails(self):
        # A further descendant gap on top of the exit composition
        # stays a new shape and still fails, strict and relaxed alike.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": "counting coverage",
                 "reason": "counting probes were retired mid-capture; "
                           "calls in the retire window were not observed"},
                {"name": "discovery subject", "reason": "process exited mid-flight"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy",
                "causes": ["skipped", "coverage_retired_slots", "pid_descendant_gaps"]}
            d["evidence"]["coverage_retired_slots"] = 68
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True,
                                         want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_loader_quiet_passes_on_system_in_strict_mode(self):
        # The loader-quiet cell disjunct covers system too: the same
        # transient shape (lone named skip, one unavailable, zero
        # hits) qualifies on the system cell with exact owned counts.
        # Shape mirrors the mt-system pass twin with 500-call totals.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "loader_discovery"]}
            d["evidence"]["loader_discovery"]["strategies"]["unavailable"] = 1
            d["evidence"]["loader_discovery"]["dlopen_timing"]["none"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("pid_descendant_gaps=0", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_loader_quiet_passes_on_mt_system_when_allowed(self):
        # Relaxed parity: the hosted public-cli leg runs mt-system
        # relaxed, so the loader-quiet shape strict accepts must also
        # pass relaxed (with the runner-noise qualification and exact
        # owned counts); a strict-only lane would let the triaged
        # failure recur on the relaxed leg.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "loader_discovery"]}
            d["evidence"]["loader_discovery"]["strategies"]["unavailable"] = 1
            d["evidence"]["loader_discovery"]["dlopen_timing"]["none"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")
        self.assertIn("pid_descendant_gaps=0", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])

    def test_learned_first_use_passes_on_system_in_strict_mode(self):
        # Fix3 (Codex B2): a file-changed learned pin that the retry
        # stages files the counted first-use row for its uncovered
        # provider; with exact owned counts, zero loss and runner
        # noise the honest disclosure qualifies strict. Shape mirrors
        # the CI run 44950781943 recovery (lossy [skipped,
        # pid_descendant_gaps], 1 first-use skip, staged=1, gaps=60).
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system")
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("pid_descendant_gaps=60", result["detail"])
        self.assertIn("discovery_skips=0", result["detail"])
        self.assertIn("learned_first_use=1", result["detail"])
        self.assertIn("learned_staged_files=1", result["detail"])

    def test_learned_first_use_passes_on_system_when_allowed(self):
        # Relaxed parity: the hosted public-cli leg runs system
        # relaxed, so the first-use shape strict accepts must also
        # pass relaxed with exact owned counts.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")
        self.assertIn("pid_descendant_gaps=60", result["detail"])
        self.assertIn("learned_first_use=1", result["detail"])
        self.assertIn("learned_staged_files=1", result["detail"])

    def test_learned_first_use_passes_on_mt_system_in_strict_mode(self):
        # The first-use cell disjunct covers mt-system too: the same
        # counted disclosure qualifies with exact owned counts.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("pid_descendant_gaps=60", result["detail"])
        self.assertIn("learned_first_use=1", result["detail"])
        self.assertIn("learned_staged_files=1", result["detail"])

    def test_learned_first_use_passes_on_mt_system_when_allowed(self):
        # Relaxed parity for mt-system with exact owned counts.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case_mt_system(mutate, allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")
        self.assertIn("pid_descendant_gaps=60", result["detail"])
        self.assertIn("learned_first_use=1", result["detail"])
        self.assertIn("learned_staged_files=1", result["detail"])

    @staticmethod
    def learned_rows(names, staged=1):
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [
                {"name": producer_const("LEARNED_SKIP_SUBJECT"),
                 "reason": producer_const(name)} for name in names]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 62
            d["evidence"]["learned_staged_files"] = staged
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        return mutate

    def test_learned_table_read_late_passes_beside_first_use(self):
        # Hosted runner, 2026-12-24: a program of the machine was gone before
        # the table of its library was read; the owned counts were exact.
        rows = self.learned_rows(["LEARNED_FIRST_RUN_REASON", "LEARNED_TABLE_LATE_REASON"])
        for allowed in (False, True):
            with self.subTest(allowed=allowed):
                result = self.run_case_mt_system(rows, allow_pid_descendant_gaps=allowed)
                self.assertIn("learned_first_use=1", result["detail"])
                self.assertIn("learned_staged_files=1", result["detail"])

    def test_learned_table_read_late_alone_doubled_or_with_two_files_fails(self):
        first, late = "LEARNED_FIRST_RUN_REASON", "LEARNED_TABLE_LATE_REASON"
        for names, staged in (([late], 1), ([first, late, late], 1), ([first, late], 2)):
            with self.subTest(names=names, staged=staged):
                result = self.run_case_mt_system(self.learned_rows(names, staged), want=1)
                self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_learned_first_use_prearm_still_fails_in_strict_mode(self):
        # The original run 44950781943 refusal stays loud: one folded
        # prearm skip with zero stagings is a real loss, never the
        # counted first-use disclosure, and still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "prearm object unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_prearm_still_fails_when_allowed(self):
        # The original refusal stays loud relaxed too.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "prearm object unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1,
                               allow_pid_descendant_gaps=True)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_without_staging_fails_in_strict_mode(self):
        # A first-use row with zero stagings is inconsistent (the row
        # files only when a file stages) and still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 0
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_two_staged_fails_in_strict_mode(self):
        # The arm pins exactly one staged file: two stagings behind
        # one row is a different phenomenon and still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 2
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_two_rows_fails_in_strict_mode(self):
        # The producer dedupes the fixed row (one per capture): two
        # identical rows still fail strict.
        def mutate(d, l, r):
            row = {
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}
            d["evidence"]["skipped"] = [dict(row), dict(row)]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_event_loss_fails_in_strict_mode(self):
        # Learning loss behind the row is not a clean disclosure and
        # still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"]["learned_event_loss"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_cap_skip_fails_in_strict_mode(self):
        # A cap refusal behind the row is not a clean disclosure and
        # still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"]["learned_cap_skipped"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_other_class_fails_in_strict_mode(self):
        # The first-use arm stays narrow: the disclosure bundled with
        # any other observation class still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy",
                "causes": ["skipped", "pid_descendant_gaps", "multi_rebuild_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["multi_rebuild_gaps"] = 1
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_count_mismatch_fails_in_strict_mode(self):
        # The first-use arm never waives exact owned counts: the
        # disclosure with a 499/500 deficit still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
            d["functions"][0]["calls"] = 499
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("owned target count differs", result["detail"])

    def test_learned_first_use_on_pid_cell_fails_in_strict_mode(self):
        # The first-use arm covers the system-scope count cells
        # only: the same disclosure on a pid cell still fails.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="profile-pid", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_on_cgroup_cell_fails_in_strict_mode(self):
        # The arm's own cell check is the only exclusion for
        # cgroup-scope cells, which reach the shared system/cgroup
        # gap branch: the same disclosure on a cgroup cell still
        # fails (this twin kills the weakened-cell-check mutant).
        def mutate(d, l, r):
            d["capture"]["scope"] = "cgroup"
            r["scope"] = "cgroup"
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="profile-cgroup", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_zero_gap_count_fails_in_strict_mode(self):
        # The arm pins a nonzero gap count alongside the gap cause:
        # the disclosure claiming the cause with a zero count is
        # inconsistent evidence (the producer derives causes from
        # counts) and still fails at the gap gate.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 0
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_quiet_stays_unruled_in_strict_mode(self):
        # A quiet first-use (zero descendant gaps, lone skipped
        # cause) stays a new shape until observed: the arm pins
        # nonzero runner noise, so this still fails strict.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped"]}
            d["evidence"]["pid_descendant_gaps"] = 0
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_modules_skipped_fails_in_strict_mode(self):
        # The first-use arm requires no skipped modules: the
        # disclosure bundled with a skipped module still fails.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"]["modules_skipped"] = [
                {"name": "discovery subject", "reason": "discovery unavailable"}]
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_unknown_status_fails_in_strict_mode(self):
        # Only the disclosed lossy first-use class qualifies: an
        # unknown status with the same row still fails.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "unknown", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_learned_first_use_with_bool_count_fails_at_gap_gate(self):
        # A boolean True gap count (True == 1 in Python) fails at the
        # gap gate instead of leaking through to the terminal check.
        def mutate(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = True
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", want=1)
        self.assertIn("lossy or unknown observation gap class",
                      result["detail"])

    def test_oracle_has_no_bare_asserts(self):
        # Fix5 (no assert-based checks): the oracle refuses via
        # require(), never bare assert, so optimization cannot
        # strip a refusal. Pinned structurally.
        tree = ast.parse(ORACLE.read_text())
        found = sorted(node.lineno for node in ast.walk(tree)
                       if isinstance(node, ast.Assert))
        self.assertEqual(found, [])

    def test_learned_first_use_verdicts_match_under_optimization(self):
        # Fix5: the first-use accepts in both summary modes and
        # the strict refusal read identically under python3 -O.
        def positive(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        strict = self.run_case(positive, cell="system",
                               python_flags=("-O",))
        self.assertEqual(strict["qualification"],
                         "owned-provider-counts-with-ambient-gap")
        self.assertIn("learned_first_use=1", strict["detail"])
        self.assertIn("learned_staged_files=1", strict["detail"])
        relaxed = self.run_case(positive, cell="system",
                                allow_pid_descendant_gaps=True,
                                python_flags=("-O",))
        self.assertEqual(relaxed["qualification"],
                         "owned-provider-counts-with-runner-noise")
        self.assertIn("learned_first_use=1", relaxed["detail"])

        def refusal(d, l, r):
            positive(d, l, r)
            d["evidence"]["learned_staged_files"] = 2
        failed = self.run_case(refusal, cell="system", want=1,
                               python_flags=("-O",))
        self.assertIn("lossy or unknown observation gap class",
                      failed["detail"])

    def test_learned_first_use_with_non_integer_counts_fails_in_strict_mode(self):
        # Fix5 (sweep A8/A10/A12): the learned counters are real
        # integers — a boolean staged count or a false loss/cap
        # flag compares equal but stays malformed.
        def base(d, l, r):
            d["evidence"]["skipped"] = [{
                "name": "learned provider file",
                "reason": "a provider file was learned after its first use; "
                          "its earlier calls were not observed"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"]["pid_descendant_gaps"] = 60
            d["evidence"]["learned_staged_files"] = 1
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        cases = (
            ("boolean staged count", {"learned_staged_files": True}),
            ("false event loss", {"learned_event_loss": False}),
            ("false cap skip", {"learned_cap_skipped": False}),
        )
        for name, over in cases:
            def mutate(d, l, r, over=over):
                base(d, l, r)
                d["evidence"].update(over)
            with self.subTest(case=name):
                result = self.run_case(mutate, cell="system", want=1)
                self.assertIn("lossy or unknown observation gap class",
                              result["detail"])

    def test_non_first_use_details_omit_the_fragment(self):
        # Fix5 (sweep F4/F5): the first-use fragment renders if and
        # only if the arm holds — accepted non-first-use shapes in
        # both summary modes never name it.
        def noise(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 1
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        relaxed = self.run_case(noise, cell="system",
                                allow_pid_descendant_gaps=True)
        self.assertEqual(relaxed["qualification"],
                         "owned-provider-counts-with-runner-noise")
        self.assertNotIn("learned_first_use", relaxed["detail"])
        strict = self.run_case(noise, cell="system")
        self.assertEqual(strict["qualification"],
                         "owned-provider-counts-with-ambient-gap")
        self.assertNotIn("learned_first_use", strict["detail"])

    def test_attribution_gap_without_noise_passes_in_both_modes(self):
        # The system counts cell never gated attribution/semantics gaps
        # (strict discloses them via PARTIAL); relaxed mode must accept
        # them too, otherwise it would be stricter than strict. Shape
        # mirrors hosted run 41743410302 (attribution_only, zero noise).
        def mutate(d, l, r):
            d["evidence"].update(semantic_unverified_slots=6,
                                  completeness="PARTIAL",
                                  verdict_detail="attribution_only")
            d["evidence"]["gap_classes"]["attribution"] = {
                "status": "withheld", "causes": ["semantic_unverified_slots"]}
            d["evidence"]["gap_classes"]["semantics"] = {
                "status": "not_applicable", "causes": []}
        strict = self.run_case(mutate, cell="system")
        self.assertEqual(strict["qualification"], "owned-provider-counts")
        relaxed = self.run_case(mutate, cell="system",
                                allow_pid_descendant_gaps=True)
        self.assertTrue(relaxed["pass"])
        self.assertIn("disclosed runner noise", relaxed["detail"])

    def test_skip_family_passes_on_system_when_allowed(self):
        # Controller ruling 2026-11-09 07:50 (supersedes the U1
        # mt-system-only pin): every system-scope cell discloses
        # exactly the named family; the flag keeps its runner-noise
        # qualification and now prints both counts.
        def mutate(d, l, r):
            d["evidence"]["pid_descendant_gaps"] = 41
            d["evidence"]["skipped"] = [{"name": "discovery subject",
                                         "reason": "discovery unavailable"}]
            d["evidence"]["gap_classes"]["observation"] = {
                "status": "lossy", "causes": ["skipped", "pid_descendant_gaps"]}
            d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
        result = self.run_case(mutate, cell="system", allow_pid_descendant_gaps=True)
        self.assertEqual(result["qualification"], "owned-provider-counts-with-runner-noise")
        self.assertIn("pid_descendant_gaps=41", result["detail"])
        self.assertIn("discovery_skips=1", result["detail"])


def burst_census(*, ambient=0, workload_tree=(), observer_tree=(), baseline_exits=(),
                 kthreads=(), extra_baselines=(), workload=123, observer=456, broken=None,
                 harness=None, harness_tree=(), logins=0, broken_chain=()):
    """Synthetic system-cell census: `ambient` foreign ssh-avalanche exits
    (login-bash children in their own session), plus in-window exits in
    the workload, observer and harness trees, pre-existing foreign exits,
    kernel-thread exits and `logins` mid-capture login sessions (a session
    leader and its shell, both born in-window), all joined against the
    same capture window. `broken_chain` exits carry an unrecorded ppid,
    so their ancestry is unknown, never foreign. `broken` corrupts the
    evidence one way (garbage, workload-mismatch, no-markers or
    no-observer) for the fail-loud twins."""
    rows = [{"type": "header", "schema": "p11scope/system-cell-census/v1",
             "workload_pid": workload, "poll_ms": 5, "census_start_mono_ns": 0}]
    rows.append({"type": "baseline", "pid": 1, "ppid": 0, "pgrp": 1,
                 "session": 1, "flags": 0, "starttime": 1})
    rows.append({"type": "baseline", "pid": 100, "ppid": 99, "pgrp": 100,
                 "session": 100, "flags": 0, "starttime": 10})
    rows.append({"type": "baseline", "pid": 123, "ppid": 100, "pgrp": 100,
                 "session": 100, "flags": 0, "starttime": 11})
    rows.append({"type": "baseline", "pid": 50, "ppid": 1, "pgrp": 50,
                 "session": 50, "flags": 0, "starttime": 5})
    if harness is not None:
        rows.append({"type": "baseline", "pid": harness, "ppid": 1, "pgrp": harness,
                     "session": harness, "flags": 0, "starttime": 6})
    for pid, ppid in extra_baselines:
        rows.append({"type": "baseline", "pid": pid, "ppid": ppid, "pgrp": 100,
                     "session": 100, "flags": 0, "starttime": 11})
    rows.append({"type": "birth", "pid": 456, "ppid": 100, "pgrp": 100,
                 "session": 100, "flags": 0, "starttime": 12, "seen_mono_ns": 100})
    rows.append({"type": "birth", "pid": 501, "ppid": 50, "pgrp": 501,
                 "session": 501, "flags": 0, "starttime": 13, "seen_mono_ns": 200})
    rows.append({"type": "birth", "pid": 502, "ppid": 501, "pgrp": 501,
                 "session": 501, "flags": 0, "starttime": 14, "seen_mono_ns": 300})
    rows.append({"type": "marker", "name": "capturing", "seen_mono_ns": 1000})
    tick = 1100
    for i in range(ambient):
        pid = 1000 + i
        rows.append({"type": "birth", "pid": pid, "ppid": 502, "pgrp": 501,
                     "session": 501, "flags": 0, "starttime": 100 + i, "seen_mono_ns": tick})
        rows.append({"type": "exit", "pid": pid, "starttime": 100 + i,
                     "birth_seen_mono_ns": tick, "exit_seen_mono_ns": tick + 50})
        tick += 1
    for pid in workload_tree:
        rows.append({"type": "birth", "pid": pid, "ppid": 123, "pgrp": 100,
                     "session": 100, "flags": 0, "starttime": 500 + pid, "seen_mono_ns": tick})
        rows.append({"type": "exit", "pid": pid, "starttime": 500 + pid,
                     "birth_seen_mono_ns": tick, "exit_seen_mono_ns": tick + 50})
        tick += 1
    for pid in observer_tree:
        rows.append({"type": "birth", "pid": pid, "ppid": 456, "pgrp": 100,
                     "session": 100, "flags": 0, "starttime": 600 + pid, "seen_mono_ns": tick})
        rows.append({"type": "exit", "pid": pid, "starttime": 600 + pid,
                     "birth_seen_mono_ns": tick, "exit_seen_mono_ns": tick + 50})
        tick += 1
    for pid in harness_tree:
        assert harness is not None, "harness_tree needs the harness root pid"
        rows.append({"type": "birth", "pid": pid, "ppid": harness, "pgrp": harness,
                     "session": harness, "flags": 0, "starttime": 900 + pid, "seen_mono_ns": tick})
        rows.append({"type": "exit", "pid": pid, "starttime": 900 + pid,
                     "birth_seen_mono_ns": tick, "exit_seen_mono_ns": tick + 50})
        tick += 1
    for login in range(logins):
        leader, shell = 2000 + 2 * login, 2001 + 2 * login
        rows.append({"type": "birth", "pid": leader, "ppid": 1, "pgrp": leader,
                     "session": leader, "flags": 0, "starttime": 950 + leader,
                     "seen_mono_ns": tick})
        rows.append({"type": "birth", "pid": shell, "ppid": leader, "pgrp": leader,
                     "session": leader, "flags": 0, "starttime": 950 + shell,
                     "seen_mono_ns": tick})
        rows.append({"type": "exit", "pid": leader, "starttime": 950 + leader,
                     "birth_seen_mono_ns": tick, "exit_seen_mono_ns": tick + 50})
        rows.append({"type": "exit", "pid": shell, "starttime": 950 + shell,
                     "birth_seen_mono_ns": tick, "exit_seen_mono_ns": tick + 50})
        tick += 1
    for pid in baseline_exits:
        rows.append({"type": "baseline", "pid": pid, "ppid": 50, "pgrp": 50,
                     "session": 50, "flags": 0, "starttime": 700 + pid})
        rows.append({"type": "exit", "pid": pid, "starttime": 700 + pid,
                     "birth_seen_mono_ns": None, "exit_seen_mono_ns": tick})
        tick += 1
    for pid in broken_chain:
        rows.append({"type": "birth", "pid": pid, "ppid": 9999, "pgrp": pid,
                     "session": pid, "flags": 0, "starttime": 960 + pid, "seen_mono_ns": tick})
        rows.append({"type": "exit", "pid": pid, "starttime": 960 + pid,
                     "birth_seen_mono_ns": tick, "exit_seen_mono_ns": tick + 50})
        tick += 1
    for pid in kthreads:
        rows.append({"type": "birth", "pid": pid, "ppid": 2, "pgrp": 0,
                     "session": 0, "flags": 0x00200000, "starttime": 800 + pid,
                     "seen_mono_ns": tick})
        rows.append({"type": "exit", "pid": pid, "starttime": 800 + pid,
                     "birth_seen_mono_ns": tick, "exit_seen_mono_ns": tick + 50})
        tick += 1
    rows.append({"type": "marker", "name": "settled", "seen_mono_ns": 2000})
    rows.append({"type": "observer", "pid": observer})
    if harness is not None:
        rows.append({"type": "harness", "pid": harness})
    rows.append({"type": "trailer", "census_stop_mono_ns": 2100})
    if broken == "workload-mismatch":
        rows[0]["workload_pid"] = 999
    if broken == "no-markers":
        rows = [row for row in rows if row.get("type") != "marker"]
    if broken == "no-observer":
        rows = [row for row in rows if row.get("type") != "observer"]
    text = "\n".join(json.dumps(row) for row in rows) + "\n"
    if broken == "garbage":
        text += "not json\n"
    return text


def ambient_census(count, *, launched=123, late=0):
    """Synthetic mt-system census with exactly `count` ambient user
    processes plus the workload itself and its four children (the
    ledger's MT_SYSTEM_CHILDREN, forked before READY as mt_fork
    does, so the harness baselines them): header bound to the
    launched pid, one baseline row per process, and the
    capturing/settled markers the bound requires. Ambient rows
    predate the workload root; `late` extra foreign rows are born
    after it and are never ambient. Exits and the trailer are
    omitted; the multi-skip bound reads baselines and markers only."""
    rows = [{"type": "header", "schema": "p11scope/system-cell-census/v1",
             "workload_pid": launched, "poll_ms": 5,
             "census_start_mono_ns": 0}]
    rows.append({"type": "baseline", "pid": launched, "ppid": 100,
                 "pgrp": 100, "session": 100, "flags": 0, "starttime": 11})
    for child in MT_SYSTEM_CHILDREN:
        rows.append({"type": "baseline", "pid": child, "ppid": launched,
                     "pgrp": 100, "session": 100, "flags": 0,
                     "starttime": 12 + child - MT_SYSTEM_CHILDREN[0]})
    for index in range(count):
        pid = 1000 + index
        rows.append({"type": "baseline", "pid": pid, "ppid": 1,
                     "pgrp": pid, "session": pid, "flags": 0,
                     "starttime": 2 + index})
    for index in range(late):
        pid = 2000 + index
        rows.append({"type": "baseline", "pid": pid, "ppid": 1,
                     "pgrp": pid, "session": pid, "flags": 0,
                     "starttime": 30 + index})
    rows.append({"type": "marker", "name": "capturing", "seen_mono_ns": 10})
    rows.append({"type": "marker", "name": "settled", "seen_mono_ns": 20})
    return "\n".join(json.dumps(row) for row in rows) + "\n"


def with_extra_row(census, row_text):
    """Insert a raw census line before the first marker row, a legal
    position (markers follow the baseline sweep), so a refusal pins
    the row's content rather than its placement."""
    marker = '{"type": "marker"'
    head, sep, tail = census.partition(marker)
    if not sep:
        raise AssertionError("census has no marker row")
    return head + row_text + "\n" + sep + tail


ORACLE_MOD = None


def oracle_module():
    """The oracle module itself (side-effect-free under runpy), for
    the table-driven domain tests that iterate its schema table."""
    global ORACLE_MOD
    if ORACLE_MOD is None:
        ORACLE_MOD = runpy.run_path(str(ORACLE))
    return ORACLE_MOD


_MISSING = object()


def multiskip_two_closed_mutate(d, l, r):
    d["evidence"]["skipped"] = [
        {"name": "discovery subject", "reason": "discovery unavailable"},
        {"name": "discovery subject", "reason": "discovery unavailable"},
    ]
    d["evidence"]["gap_classes"]["observation"] = {
        "status": "lossy", "causes": ["skipped"]}
    d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")


def domain_row(kind, field, value):
    """A complete valid row of kind with field violated (value or
    _MISSING to omit the key). Fresh pid 3000 keeps baseline
    uniqueness out of the verdict, so a refusal pins the field."""
    rows = {
        "baseline": {"type": "baseline", "pid": 3000, "ppid": 1,
                     "pgrp": 3000, "session": 3000, "flags": 0,
                     "starttime": 5},
        "birth": {"type": "birth", "pid": 3000, "ppid": 1, "pgrp": 3000,
                  "session": 3000, "flags": 0, "starttime": 12,
                  "seen_mono_ns": 15},
        "ephemeral": {"type": "ephemeral", "pid": 3000, "seen_mono_ns": 15},
        "exit": {"type": "exit", "pid": 3000, "starttime": 9,
                 "birth_seen_mono_ns": None, "exit_seen_mono_ns": 25},
        "trailer": {"type": "trailer", "census_stop_mono_ns": 30},
        "observer": {"type": "observer", "pid": 456},
        "harness": {"type": "harness", "pid": 789},
    }
    row = dict(rows[kind])
    if value is _MISSING:
        del row[field]
    else:
        row[field] = value
    return json.dumps(row)


def domain_violations(spec):
    """Out-of-domain values for a table spec: (case, value) pairs.
    New spec shapes must extend this (unknown shapes raise) so the
    table test cannot silently skip them."""
    shape = spec[0]
    if shape == "range":
        _shape, lo, hi = spec
        return [("below", lo - 1), ("above", hi + 1),
                ("wrong-type", "x"), ("missing", _MISSING)]
    if shape == "enum":
        return [("wrong-value", "bogus"), ("wrong-type", 42),
                ("missing", _MISSING)]
    if shape == "nullor_range":
        _shape, lo, hi = spec
        return [("below", lo - 1), ("above", hi + 1),
                ("wrong-type", "x"), ("missing", _MISSING)]
    if shape == "cond":
        _shape, lo, hi = spec
        return [("below", lo - 1), ("above", hi + 1),
                ("wrong-type", "x"), ("missing", _MISSING),
                ("zero-unqualified", 0)]
    raise AssertionError("unknown census domain spec: %r" % (spec,))


def domain_census(base, kind, field, value):
    """base census (passing) with one field violated: header and marker
    rows are modified in place (a second header or marker would refuse
    for cardinality instead), all other rows appended."""
    if kind == "header":
        lines = base.splitlines()
        header = json.loads(lines[0])
        if header.get("type") != "header":
            raise AssertionError("census does not start with a header")
        if value is _MISSING:
            del header[field]
        else:
            header[field] = value
        lines[0] = json.dumps(header)
        return "\n".join(lines) + "\n"
    if kind == "marker":
        lines = base.splitlines()
        for index, line in enumerate(lines):
            row = json.loads(line)
            if row.get("type") == "marker" and row.get("name") == "capturing":
                if value is _MISSING:
                    del row[field]
                else:
                    row[field] = value
                lines[index] = json.dumps(row)
                return "\n".join(lines) + "\n"
        raise AssertionError("no capturing marker")
    if kind == "*":
        if field != "type":
            raise AssertionError("unexpected *-kind field: %r" % field)
        if value is _MISSING:
            return base + "{}\n"
        return base + json.dumps({"type": value}) + "\n"
    return base + domain_row(kind, field, value) + "\n"


def producer_census_source():
    return (ROOT / "scripts/system-cell-census.py").read_text(encoding="utf-8")


def producer_emitted_fields():
    """(kind, field) pairs from every json.dumps row the census
    producer can emit (statically: literal type tag plus literal
    keys). Anything but a statically known row fails loudly so the
    table cannot silently miss a producer shape."""
    pairs = set()
    tree = ast.parse(producer_census_source())
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "dumps" and node.args):
            continue
        arg = node.args[0]
        if not isinstance(arg, ast.Dict):
            raise AssertionError("producer row shape not statically known")
        keys = [key.value for key in arg.keys if isinstance(key, ast.Constant)]
        kinds = [value.value for key, value in zip(arg.keys, arg.values)
                 if isinstance(key, ast.Constant) and key.value == "type"
                 and isinstance(value, ast.Constant)]
        if len(kinds) != 1 or any(not isinstance(key, str) for key in keys):
            raise AssertionError("producer row shape not statically known")
        for key in keys:
            pairs.add((kinds[0], key))
    if not pairs:
        raise AssertionError("no producer census rows found")
    return pairs


def producer_pid_ceiling():
    """The pid ceiling literal from live_pids (`0 < pid <= 1 << 30`)."""
    tree = ast.parse(producer_census_source())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "live_pids":
            for sub in ast.walk(node):
                if (isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.LShift)
                        and isinstance(sub.left, ast.Constant) and sub.left.value == 1
                        and isinstance(sub.right, ast.Constant)):
                    return 1 << sub.right.value
    raise AssertionError("producer pid ceiling not found")


def producer_schema():
    tree = ast.parse(producer_census_source())
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == "SCHEMA"
                and isinstance(node.value, ast.Constant)):
            return node.value.value
    raise AssertionError("producer SCHEMA not found")


def burst_mutate(gaps):
    def mutate(d, l, r):
        d["evidence"]["pid_descendant_gaps"] = gaps
        d["evidence"]["gap_classes"]["observation"] = {
            "status": "lossy", "causes": ["pid_descendant_gaps"]}
        d["evidence"].update(completeness="PARTIAL", verdict_detail="concrete_gap")
    return mutate


def phase_mutate(gaps, *, loop_start, loop_end):
    """The lone burst shape plus the product's own capture-loop window:
    the census join clamps to it, so exits outside never count."""
    def mutate(d, l, r):
        burst_mutate(gaps)(d, l, r)
        d["evidence"]["scheduling"]["phase_mono_ns"] = {
            "attach_mono_ns": 900, "loop_start_mono_ns": loop_start,
            "loop_end_mono_ns": loop_end, "loop_end_reason": "expiry"}
    return mutate


class BurstClassificationTests(unittest.TestCase):
    """Ambient-burst arm, evidence-only: the census join is appended to
    the failure detail and never accepts a burst; only the lone-gap arm
    passes, with exact owned counts."""
    run_case = OracleTests.run_case
    run_case_mt_system = RunnerNoiseTests.run_case_mt_system

    def test_burst_fully_joined_stays_a_failure_with_census_evidence(self):
        # The sm1 shape (pdg=37, census-joined ssh avalanche): count
        # cover is not proof, so the cell still fails, with the exact
        # join accounting in the detail.
        result = self.run_case(burst_mutate(37), cell="system", want=1,
                               census=burst_census(ambient=37))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=37", result["detail"])
        self.assertIn("workload_unproven=0", result["detail"])
        self.assertIn("observer_tree_exits_observed=0", result["detail"])

    def test_burst_with_one_unproven_gap_stays_a_failure_with_census_evidence(self):
        # 37 joined ambient plus one unattributed gap: evidence, not a
        # pass; the lone-gap ceiling no longer reaches past one gap.
        result = self.run_case(burst_mutate(38), cell="system", want=1,
                               census=burst_census(ambient=37))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=37", result["detail"])
        self.assertIn("workload_unproven=1", result["detail"])

    def test_burst_with_two_unproven_gaps_fails_in_strict_mode(self):
        # Two unattributed gaps are not a lone gap, however large the
        # joined ambient burst beside them.
        result = self.run_case(burst_mutate(39), cell="system", want=1,
                               census=burst_census(ambient=37))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=37", result["detail"])
        self.assertIn("workload_unproven=2", result["detail"])

    def test_burst_over_join_is_noted_never_raised(self):
        # The census can join more exits than the product gaps (a login
        # bash the scope walk listed is no gap): the note records the
        # over-join and the cell fails on its gap count, never on the
        # join arithmetic.
        result = self.run_case(burst_mutate(37), cell="system", want=1,
                               census=burst_census(ambient=38))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("over-join", result["detail"])
        self.assertIn("ambient_proven=38", result["detail"])

    def test_over_join_with_lone_gap_reports_the_gap(self):
        # One gap with two joined exits: the over-join never raises, so
        # the lone-gap arm passes exactly the cell that passes today.
        result = self.run_case(burst_mutate(1), cell="system",
                               census=burst_census(ambient=2))
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("pid_descendant_gaps=1", result["detail"])

    def test_workload_tree_exits_are_never_joined(self):
        # A census exit descending from the workload is not ambient: it
        # never joins, and the two-gap cell fails with the workload
        # observation in the census note.
        result = self.run_case(burst_mutate(2), cell="system", want=1,
                               census=burst_census(ambient=1, workload_tree=(124,)))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=1", result["detail"])
        self.assertIn("workload_tree_exits_observed=1", result["detail"])
        self.assertIn("workload_unproven=1", result["detail"])
        result = self.run_case(burst_mutate(3), cell="system", want=1,
                               census=burst_census(ambient=1, workload_tree=(124,)))
        self.assertIn("lossy or unknown observation gap class", result["detail"])

    def test_observer_tree_exits_are_never_joined(self):
        # Observer children (a regressed self-probe fork) are not ambient
        # either: two of them with no foreign burst still fail strict.
        result = self.run_case(burst_mutate(2), cell="system", want=1,
                               census=burst_census(observer_tree=(457, 458)))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("observer_tree_exits_observed=2", result["detail"])

    def test_malformed_census_fails_loud_instead_of_lone_pass(self):
        # Corrupt census evidence fails closed: one gap with a garbage
        # census must not silently fall back to the lone-gap pass.
        result = self.run_case(burst_mutate(1), cell="system", want=1,
                               census=burst_census(ambient=1, broken="garbage"))
        self.assertIn("census", result["detail"])
        self.assertNotIn("lossy or unknown observation gap class", result["detail"])

    def test_census_bound_to_launched_pid(self):
        # A census for another workload proves nothing about this cell.
        result = self.run_case(burst_mutate(37), cell="system", want=1,
                               census=burst_census(ambient=37, broken="workload-mismatch"))
        self.assertIn("census workload", result["detail"])

    def test_pre_existing_foreign_exits_are_not_joined(self):
        # A foreign exit without an in-window birth was alive at the
        # initial scope walk, so it was listed, not a gap: it never
        # joins, and the two-gap cell fails with one proven ambient.
        result = self.run_case(burst_mutate(2), cell="system", want=1,
                               census=burst_census(ambient=1, baseline_exits=(777,)))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=1", result["detail"])
        self.assertIn("workload_unproven=1", result["detail"])

    def test_burst_keeps_counts_exact(self):
        # The census arm never waives exact owned counts: a 499/500
        # deficit with a fully joined lone gap still fails strict on
        # the counts, past the gap gate.
        def mutate(d, l, r):
            burst_mutate(1)(d, l, r)
            d["functions"][0]["calls"] = 499
        result = self.run_case(mutate, cell="system", want=1,
                               census=burst_census(ambient=1))
        self.assertIn("owned target count differs", result["detail"])

    def test_burst_with_provider_linked_hint_fails(self):
        # The provider-subject check still guards the lone gap the
        # census arm annotates: a hint linking a gap subject to the
        # watched provider is not ambient.
        def mutate(d, l, r):
            burst_mutate(1)(d, l, r)
            d["evidence"]["gap_exe_hints"] = {
                "label": "STATIC HINT", "scope": "test",
                "links_provider": 1, "links_pkcs11_loader": 0,
                "no_static_link_within_scope": 0, "unknown": 0}
        result = self.run_case(mutate, cell="system", want=1,
                               census=burst_census(ambient=1))
        self.assertIn("ambient gap subject links the watched provider", result["detail"])

    def test_burst_without_window_markers_fails(self):
        # No capture window, no join: a census that never observed the
        # capturing/settled markers cannot place any exit in-window.
        result = self.run_case(burst_mutate(2), cell="system", want=1,
                               census=burst_census(ambient=2, broken="no-markers"))
        self.assertIn("census capture window", result["detail"])

    def test_burst_without_observer_pid_fails(self):
        # No single observer pid, no observer tree to exclude: the join
        # cannot tell a regressed self-probe fork from ambient, so the
        # census fails closed.
        result = self.run_case(burst_mutate(37), cell="system", want=1,
                               census=burst_census(ambient=37, broken="no-observer"))
        self.assertIn("census names no single observer pid", result["detail"])

    def test_lone_gap_with_full_census_join_reports_the_gap(self):
        # One gap fully joined by the census stays the lone ambient
        # gap: the evidence-only arm annotates failures, never labels
        # passes.
        result = self.run_case(burst_mutate(1), cell="system",
                               census=burst_census(ambient=1))
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("pid_descendant_gaps=1", result["detail"])

    def test_lone_gap_with_zero_ambient_joins_reports_the_gap(self):
        # The quiet-host everyday case: one gap, nothing joined, is the
        # lone ambient gap, not a burst (nothing burst and nothing was
        # proven ambient).
        result = self.run_case(burst_mutate(1), cell="system",
                               census=burst_census(ambient=0))
        self.assertEqual(result["qualification"], "owned-provider-counts-with-ambient-gap")
        self.assertIn("pid_descendant_gaps=1", result["detail"])

    def test_burst_stays_a_failure_on_mt_system_with_census_evidence(self):
        # Mt-system twin: the ledger children are workload roots, the
        # foreign avalanche joins the same way, and the cell still
        # fails with the accounting in the detail.
        mt_census = burst_census(ambient=5, extra_baselines=[(124, 123), (125, 123),
                                                             (126, 123), (127, 123)])
        result = self.run_case_mt_system(burst_mutate(5), want=1, census=mt_census)
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=5", result["detail"])
        self.assertIn("workload_unproven=0", result["detail"])

    def test_burst_with_two_unproven_gaps_fails_on_mt_system_in_strict_mode(self):
        # The mt-system failure carries the same census accounting.
        mt_census = burst_census(ambient=5, extra_baselines=[(124, 123), (125, 123),
                                                             (126, 123), (127, 123)])
        result = self.run_case_mt_system(burst_mutate(7), want=1, census=mt_census)
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=5", result["detail"])
        self.assertIn("workload_unproven=2", result["detail"])

    def test_kernel_thread_exits_are_never_joined(self):
        # A PF_KTHREAD exit inside the window is not a user gap the
        # product would count, so it never joins: one joined ambient
        # plus one kthread exit fails with a remainder of one.
        result = self.run_case(burst_mutate(2), cell="system", want=1,
                               census=burst_census(ambient=1, kthreads=(31,)))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=1", result["detail"])
        self.assertIn("workload_unproven=1", result["detail"])

    def test_harness_tree_exits_are_never_joined(self):
        # The harness tail (terminate sleeps) forks inside the capture
        # window: harness-tree exits are a never-joined root, so one
        # in-window harness child plus one foreign exit fails a
        # two-gap cell with exactly one proven ambient.
        result = self.run_case(burst_mutate(2), cell="system", want=1,
                               census=burst_census(ambient=1, harness=789,
                                                   harness_tree=(790,)))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=1", result["detail"])
        self.assertIn("harness_tree_exits_observed=1", result["detail"])
        self.assertIn("workload_unproven=1", result["detail"])

    def test_mid_capture_login_avalanche_joins_as_ambient(self):
        # A login session born mid-capture (leader plus shell, own
        # session, complete chain to init) joins as ambient evidence:
        # two joined exits against three gaps fail with the count.
        result = self.run_case(burst_mutate(3), cell="system", want=1,
                               census=burst_census(logins=1))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=2", result["detail"])
        self.assertIn("workload_unproven=1", result["detail"])

    def test_broken_ancestry_chain_is_unknown_never_foreign(self):
        # An exit whose ppid was never recorded proves nothing about
        # its tree: it stays unknown, never joins as ambient, and the
        # two-gap cell fails with one proven ambient beside it.
        result = self.run_case(burst_mutate(2), cell="system", want=1,
                               census=burst_census(ambient=1, broken_chain=(5000,)))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=1", result["detail"])
        self.assertIn("unknown_ancestry_exits_observed=1", result["detail"])
        self.assertIn("workload_unproven=1", result["detail"])

    def test_census_window_clamps_to_the_product_loop(self):
        # The product's own loop window clamps the census markers: both
        # foreign exits land outside the loop, so nothing joins and the
        # two-gap cell fails with zero proven ambient.
        result = self.run_case(phase_mutate(2, loop_start=1900, loop_end=1950),
                               cell="system", want=1,
                               census=burst_census(ambient=2))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=0", result["detail"])
        self.assertIn("workload_unproven=2", result["detail"])

    def test_census_window_covering_loop_joins_inside_it(self):
        # A loop window covering the census markers changes nothing:
        # both foreign exits sit inside both windows and join.
        result = self.run_case(phase_mutate(2, loop_start=1000, loop_end=2000),
                               cell="system", want=1,
                               census=burst_census(ambient=2))
        self.assertIn("lossy or unknown observation gap class", result["detail"])
        self.assertIn("ambient_proven=2", result["detail"])
        self.assertIn("workload_unproven=0", result["detail"])

    def test_duplicate_census_exits_fail_loud(self):
        # One process exits once: a doubled exit line is corrupt
        # evidence, and double-joining it would mask a workload gap.
        census = burst_census(ambient=1)
        doubled = census + [line for line in census.splitlines()
                            if '"exit"' in line][0] + "\n"
        result = self.run_case(burst_mutate(2), cell="system", want=1, census=doubled)
        self.assertIn("census exit is recorded twice", result["detail"])


class KI47BurstTests(unittest.TestCase):
    """KI-47 ambient-burst KNOWN-FAILING: the exact burst shape on the four
    --system counter/select cells reports KNOWN-FAILING, never PASS; any
    other shape stays FAIL. Fixtures are the two real failing records plus
    a clean PASS record from the public-cli host artifacts."""

    FIXTURES = ROOT / "tests/fixtures/public-cli-ki47"

    @classmethod
    def evidence(cls, name):
        doc = json.loads((cls.FIXTURES / name).read_text(encoding="utf-8"))
        return doc["evidence"]

    @classmethod
    def oracle(cls):
        return runpy.run_path(str(ORACLE))

    def test_burst_62_5_reports_known_failing(self):
        oracle = self.oracle()
        evidence = self.evidence("counter-latency-system-burst-62-5.json")
        signature = oracle["ki47_burst_signature"](evidence, "counter-latency-system")
        self.assertEqual(signature, {"cell": "counter-latency-system",
                                     "branch": "ambient_burst_exact_counts"})

    def test_burst_9_0_reports_known_failing(self):
        oracle = self.oracle()
        evidence = self.evidence("counter-counts-system-burst-9-0.json")
        signature = oracle["ki47_burst_signature"](evidence, "counter-counts-system")
        self.assertEqual(signature, {"cell": "counter-counts-system",
                                     "branch": "ambient_burst_exact_counts"})

    def test_pass_1_0_is_not_a_burst(self):
        # The clean single-gap shape stays PASS via ok_partial_exact;
        # it must never report KNOWN-FAILING.
        oracle = self.oracle()
        evidence = self.evidence("counter-counts-system-pass-1-0.json")
        self.assertIsNone(oracle["ki47_burst_signature"](evidence, "counter-counts-system"))

    def test_loss_counter_stays_fail(self):
        oracle = self.oracle()
        for name, cell in (("counter-latency-system-burst-62-5.json", "counter-latency-system"),
                           ("counter-counts-system-burst-9-0.json", "counter-counts-system")):
            base = self.evidence(name)
            for key in oracle["LOSS_COUNTERS"]:
                mutated = copy.deepcopy(base)
                mutated[key] = 1
                self.assertIsNone(oracle["ki47_burst_signature"](mutated, cell),
                                  f"{name} {key}=1 must stay FAIL")

    def test_incomplete_ring_stays_fail(self):
        oracle = self.oracle()
        for name, cell in (("counter-latency-system-burst-62-5.json", "counter-latency-system"),
                           ("counter-counts-system-burst-9-0.json", "counter-counts-system")):
            base = self.evidence(name)
            for mutate, label in (
                (lambda ev: ev["ring_accounting"]["discovery"].update(dropped=1), "dropped=1"),
                (lambda ev: ev["ring_accounting"]["discovery"].update(still_queued=1), "still_queued=1"),
                (lambda ev: ev["ring_accounting"]["discovery"].update(unexplained=1), "unexplained=1"),
                (lambda ev: ev["ring_accounting"]["discovery"].update(
                    consumed=ev["ring_accounting"]["discovery"]["produced"] - 1),
                 "consumed!=produced"),
            ):
                mutated = copy.deepcopy(base)
                mutate(mutated)
                self.assertIsNone(oracle["ki47_burst_signature"](mutated, cell),
                                  f"{name} {label} must stay FAIL")

    def test_unproven_drain_stays_fail(self):
        oracle = self.oracle()
        for name, cell in (("counter-latency-system-burst-62-5.json", "counter-latency-system"),
                           ("counter-counts-system-burst-9-0.json", "counter-counts-system")):
            base = self.evidence(name)
            cases = []
            drained = copy.deepcopy(base)
            drained["drain_proven"] = False
            cases.append((drained, "drain_proven=False"))
            unproven = copy.deepcopy(base)
            unproven["stop_quiescence"] = {"state": "unproven", "post_q_events": False,
                                          "post_q_discovery": False}
            cases.append((unproven, "stop unproven"))
            postq = copy.deepcopy(base)
            postq["stop_quiescence"] = {"state": "proven", "post_q_events": True,
                                       "post_q_discovery": False}
            cases.append((postq, "post_q_events=True"))
            sink = copy.deepcopy(base)
            sink["scheduling"]["sink_dropped_bytes"] = 1
            cases.append((sink, "sink_dropped_bytes=1"))
            truncated = copy.deepcopy(base)
            truncated["scheduling"]["terminal_drain_truncated"] = True
            cases.append((truncated, "terminal_drain_truncated=True"))
            capture = copy.deepcopy(base)
            capture["scheduling"]["capture_event_loss"] = 1
            cases.append((capture, "capture_event_loss=1"))
            for mutated, label in cases:
                self.assertIsNone(oracle["ki47_burst_signature"](mutated, cell),
                                  f"{name} {label} must stay FAIL")

    def test_other_gap_class_stays_fail(self):
        oracle = self.oracle()
        for name, cell in (("counter-latency-system-burst-62-5.json", "counter-latency-system"),
                           ("counter-counts-system-burst-9-0.json", "counter-counts-system")):
            base = self.evidence(name)
            lone = copy.deepcopy(base)
            lone["gap_classes"]["observation"] = {"status": "lossy", "causes": ["pid_descendant_gaps"]}
            lone["skipped"] = []
            self.assertIsNone(oracle["ki47_burst_signature"](lone, cell),
                              f"{name} lone gap must stay FAIL")
            quiet = copy.deepcopy(base)
            quiet["gap_classes"]["observation"] = {"status": "lossy", "causes": ["skipped"]}
            self.assertIsNone(oracle["ki47_burst_signature"](quiet, cell),
                              f"{name} quiet causes must stay FAIL")
            extra = copy.deepcopy(base)
            extra["gap_classes"]["observation"] = {"status": "lossy",
                                                  "causes": ["skipped", "pid_descendant_gaps",
                                                             "loader_discovery"]}
            self.assertIsNone(oracle["ki47_burst_signature"](extra, cell),
                              f"{name} extra cause must stay FAIL")
            norow = copy.deepcopy(base)
            norow["skipped"] = []
            self.assertIsNone(oracle["ki47_burst_signature"](norow, cell),
                              f"{name} missing row must stay FAIL")

    def test_other_cell_stays_fail(self):
        oracle = self.oracle()
        for name in ("counter-latency-system-burst-62-5.json",
                     "counter-counts-system-burst-9-0.json"):
            evidence = self.evidence(name)
            for cell in ("counter-counts-pid", "counter-latency-pid", "system",
                         "mt-system", "mt-system-metrics", "metrics-cgroup"):
                self.assertIsNone(oracle["ki47_burst_signature"](evidence, cell),
                                  f"{name} cell={cell} must stay FAIL")

    def test_all_admitted_split_with_row_is_not_a_burst(self):
        # The producer files the scope row only for gaps past
        # admitted: an all-admitted split carrying the row is
        # contradictory evidence, never the KI-47 burst.
        oracle = self.oracle()
        for name, cell in (("counter-latency-system-burst-62-5.json", "counter-latency-system"),
                           ("counter-counts-system-burst-9-0.json", "counter-counts-system")):
            base = self.evidence(name)
            self.assertIsNotNone(oracle["ki47_burst_signature"](base, cell),
                                 f"{name} must stay a burst")
            fully = copy.deepcopy(base)
            fully["pid_descendant_gaps_admitted"] = fully["pid_descendant_gaps"]
            self.assertIsNone(oracle["ki47_burst_signature"](fully, cell),
                              f"{name} all-admitted with a row must stay FAIL")

    def test_full_judge_reports_known_failing_with_sidecar(self):
        # End-to-end: the exact burst through judge() raises KnownFailing
        # (never PASS), and main() writes the run-bound typed sidecar
        # with qualification expected-failure. A lossy twin stays FAIL
        # with no sidecar.
        oracle = self.oracle()
        report, ledger, receipt = inputs(metrics=True, system=True)
        receipt["cell"] = "counter-counts-system"
        row = dict(oracle["METRICS_SHORT_LIVED_SKIP"])
        evidence = report["evidence"]
        evidence.update(
            completeness="PARTIAL", verdict_detail="concrete_gap",
            skipped=[row], modules_skipped=[],
            pid_descendant_gaps=9, pid_descendant_gaps_admitted=0,
            coverage_retired_slots=0, multi_rebuild_gaps=0,
            drain_proven=True,
            stop_quiescence={"state": "proven", "post_q_events": False,
                             "post_q_discovery": False},
            ring_accounting={"discovery": {"produced": 19, "consumed": 19, "dropped": 0,
                                           "still_queued": 0, "unexplained": 0}},
            scheduling={"terminal_drain_truncated": False, "sink_dropped_bytes": 0,
                        "capture_event_loss": 0, "capture_discovery_loss": 0,
                        "detach_event_loss": 0, "detach_discovery_loss": 0},
        )
        evidence["gap_classes"]["observation"] = {"status": "lossy",
                                                 "causes": ["skipped", "pid_descendant_gaps"]}
        for key in oracle["LOSS_COUNTERS"]:
            evidence[key] = 0
        # Counter cells need fresh collection metadata and window-safe timing.
        evidence["counter_collection"] = {"mode": "counts", "generation": 1,
                                          "status": "fresh", "discontinuity": False,
                                          "failure": None,
                                          "health": {"saturated": False, "contended": False}}
        with self.assertRaises(oracle["KnownFailing"]) as raised:
            oracle["judge"](json.dumps(report), "\n".join(ledger) + "\n",
                            receipt, "counter-counts-system")
        self.assertEqual(raised.exception.signature,
                         {"cell": "counter-counts-system", "branch": "ambient_burst_exact_counts"})
        self.assertIn("KNOWN-FAILING (KI-47)", str(raised.exception))
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "report").write_text(json.dumps(report), encoding="utf-8")
            (tmp / "ledger").write_text("\n".join(ledger) + "\n", encoding="utf-8")
            (tmp / "receipt").write_text(json.dumps(receipt), encoding="utf-8")
            sidecar = tmp / "counter-counts-system.typed-failure.json"
            proc = subprocess.run(
                [sys.executable, "-I", str(ORACLE),
                 "--report", str(tmp / "report"), "--ledger", str(tmp / "ledger"),
                 "--receipt", str(tmp / "receipt"), "--cell", "counter-counts-system",
                 "--known-failing-sidecar", str(sidecar), "--run-id", "run-1"],
                capture_output=True, text=True, timeout=5)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            result = json.loads(proc.stdout)
            self.assertFalse(result["pass"])
            self.assertEqual(result["qualification"], "expected-failure")
            self.assertEqual(result["run_id"], "run-1")
            self.assertIn("KNOWN-FAILING (KI-47)", result["detail"])
            self.assertEqual(json.loads(sidecar.read_text(encoding="utf-8")),
                             {"cell": "counter-counts-system", "run_id": "run-1",
                              "signature": {"branch": "ambient_burst_exact_counts",
                                            "cell": "counter-counts-system"}})
            # A lossy twin stays FAIL with no sidecar.
            evidence["event_loss"] = 1
            (tmp / "report").write_text(json.dumps(report), encoding="utf-8")
            sidecar.unlink()
            proc = subprocess.run(
                [sys.executable, "-I", str(ORACLE),
                 "--report", str(tmp / "report"), "--ledger", str(tmp / "ledger"),
                 "--receipt", str(tmp / "receipt"), "--cell", "counter-counts-system",
                 "--known-failing-sidecar", str(sidecar), "--run-id", "run-1"],
                capture_output=True, text=True, timeout=5)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            result = json.loads(proc.stdout)
            self.assertFalse(result["pass"])
            self.assertEqual(result["qualification"], "failed")
            self.assertFalse(sidecar.exists())

    def test_sidecar_without_a_run_id_is_refused(self):
        # A sidecar request without --run-id writes no unbound record:
        # the row stays failed and names the missing binding.
        oracle = self.oracle()
        report, ledger, receipt = inputs(metrics=True, system=True)
        receipt["cell"] = "counter-counts-system"
        row = dict(oracle["METRICS_SHORT_LIVED_SKIP"])
        evidence = report["evidence"]
        evidence.update(
            completeness="PARTIAL", verdict_detail="concrete_gap",
            skipped=[row], modules_skipped=[],
            pid_descendant_gaps=9, pid_descendant_gaps_admitted=0,
            coverage_retired_slots=0, multi_rebuild_gaps=0,
            drain_proven=True,
            stop_quiescence={"state": "proven", "post_q_events": False,
                             "post_q_discovery": False},
            ring_accounting={"discovery": {"produced": 19, "consumed": 19, "dropped": 0,
                                           "still_queued": 0, "unexplained": 0}},
            scheduling={"terminal_drain_truncated": False, "sink_dropped_bytes": 0,
                        "capture_event_loss": 0, "capture_discovery_loss": 0,
                        "detach_event_loss": 0, "detach_discovery_loss": 0},
        )
        evidence["gap_classes"]["observation"] = {"status": "lossy",
                                                 "causes": ["skipped", "pid_descendant_gaps"]}
        for key in oracle["LOSS_COUNTERS"]:
            evidence[key] = 0
        evidence["counter_collection"] = {"mode": "counts", "generation": 1,
                                          "status": "fresh", "discontinuity": False,
                                          "failure": None,
                                          "health": {"saturated": False, "contended": False}}
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "report").write_text(json.dumps(report), encoding="utf-8")
            (tmp / "ledger").write_text("\n".join(ledger) + "\n", encoding="utf-8")
            (tmp / "receipt").write_text(json.dumps(receipt), encoding="utf-8")
            sidecar = tmp / "counter-counts-system.typed-failure.json"
            proc = subprocess.run(
                [sys.executable, "-I", str(ORACLE),
                 "--report", str(tmp / "report"), "--ledger", str(tmp / "ledger"),
                 "--receipt", str(tmp / "receipt"), "--cell", "counter-counts-system",
                 "--known-failing-sidecar", str(sidecar)],
                capture_output=True, text=True, timeout=5)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            result = json.loads(proc.stdout)
            self.assertFalse(result["pass"])
            self.assertEqual(result["qualification"], "failed")
            self.assertIn("needs --run-id", result["detail"])
            self.assertFalse(sidecar.exists())


# Test-only independent mapping code runs in both separate lifecycle children.
FAKE_MAPPING = '''
def mapped_identity(path):
 import ctypes,mmap
 with open(path,'rb') as stream:
  with mmap.mmap(stream.fileno(),0,access=mmap.ACCESS_COPY) as view:
   address=ctypes.addressof(ctypes.c_char.from_buffer(view))
   found=[]
   for line in pathlib.Path('/proc/self/maps').read_text().splitlines():
    fields=line.split(); lo,hi=(int(v,16) for v in fields[0].split('-'))
    if lo<=address<hi: found.append(([int(v,16) for v in fields[3].split(':')],int(fields[4])))
   assert len(found)==1
   return found[0]
'''

FAKE_FIXTURE = '''#!/usr/bin/python3
import json, os, pathlib, signal, sys, time
''' + FAKE_MAPPING + '''
cell = os.environ.get('CONTROL_CELL', 'profile-pid')
if cell == 'mt-exact':
 module, threads, secs, pre, gate = sys.argv[1:]; iters = '7'
else: module, iters, pace, gate = sys.argv[1:]
root = pathlib.Path(gate).parent
(root / 'fixture.pid').write_text(str(os.getpid()))
mode = os.environ['CONTROL_MODE']
names = ['C_GenerateRandom','C_DigestInit','C_Digest','C_FindObjectsInit','C_FindObjects','C_FindObjectsFinal']
if cell == 'mt-exact': names=names[:1]
dev,ino = mapped_identity(module)
for i, name in enumerate(names):
 print('TARGET '+json.dumps({'name':name,'dev':dev,'ino':ino,'file_offset':4096+i*16}), flush=True)
print('READY pid=%d' % (123 if mode=='wrong-ready-pid' else os.getpid()), flush=True)
while not pathlib.Path(gate).exists(): time.sleep(.02)
(root / 'readiness-before-release.json').write_text(json.dumps(
 'p11scope: capturing:' in (root / (cell + '.stderr')).read_text()))
(root / 'released').write_text('yes')
if mode != 'missing-ledger':
 print('LEDGER '+json.dumps({'schema':'p11scope/public-cli-ledger/v1','pid':os.getpid(),'complete':True,
 'functions':[{'name':n,'attempts':int(iters),'successful':int(iters)} for n in names]}), flush=True)
if cell == 'mt-exact' and mode != 'missing-ledger': sys.exit(0)
signal.signal(signal.SIGTERM, lambda a,b: sys.exit(0))
while True: time.sleep(.02)
'''
FAKE_OBSERVER = '''#!/usr/bin/python3
import hashlib,json,os,pathlib,signal,sys,time
''' + FAKE_MAPPING + '''
out=pathlib.Path(sys.argv[sys.argv.index('-o')+1]); root=pathlib.Path(os.environ.get('CONTROL_OUT',str(out.parent)))
(root / 'selected-output.json').write_text(json.dumps(str(out)))
(root / 'observer-argv.json').write_text(json.dumps(sys.argv[1:]))
(root / 'observer.pid').write_text(str(os.getpid()))
shim_log=os.environ.get('SHIM_LOG')
if shim_log:
 with open(shim_log,'a') as f: f.write('OBSERVER_START' + chr(10))
mode=os.environ['CONTROL_MODE']
if mode=='exits-before-ready': sys.exit(17)
if mode=='ignore-term': signal.signal(signal.SIGTERM, signal.SIG_IGN)
if mode in ('never-ready','stale-output','ignore-term'):
 while True: time.sleep(.02)
print('p11scope: capturing: controlled',file=sys.stderr,flush=True)
while not (root/(out.stem+'.gate')).exists(): time.sleep(.02)
time.sleep(.1)
module=pathlib.Path(os.environ['MODULE']); dev,ino=mapped_identity(module)
obj={'dev':dev,'ino':ino,'sha256':hashlib.sha256(module.read_bytes()).hexdigest()}
names=['C_GenerateRandom','C_DigestInit','C_Digest','C_FindObjectsInit','C_FindObjects','C_FindObjectsFinal']
if out.stem == 'mt-exact': names=names[:1]
report=json.loads(pathlib.Path(os.environ['CONTROL_REPORT']).read_text())
report['functions']=report['functions'][:len(names)]
report['evidence']['slots']=len(names)
for i,row in enumerate(report['functions']):
 row['target']={'object':obj,'file_offset':4096+i*16}
 row['module']=obj
report['evidence']['discovery']=[dict(obj,path=str(module),tables=[{}])]
out.write_text(json.dumps(report))
if shim_log:
 with open(shim_log,'a') as f: f.write('OBSERVER_EXIT' + chr(10))
'''

FAKE_SIGNAL_PARENT = '''#!/usr/bin/python3
import json,os,pathlib,signal,subprocess,sys,time
out=pathlib.Path(sys.argv[sys.argv.index('-o')+1]);root=pathlib.Path(os.environ.get('CONTROL_OUT',str(out.parent)))
(root/'selected-output.json').write_text(json.dumps(str(out)))
self_stat=pathlib.Path('/proc/self/stat').read_text().rsplit(') ',1)[1].split()
(root/'signal-parent.json').write_text(json.dumps({'pid':os.getpid(),'generation':int(self_stat[19])}))
received=0
def interrupt(a,b):
 global received
 received+=1
signal.signal(signal.SIGINT,interrupt)
mode=os.environ['CONTROL_SIGNAL_MODE']
print('p11scope: capturing: controlled signal parent',file=sys.stderr,flush=True)
if mode=='delayed': time.sleep(.4)
command=sys.argv[sys.argv.index('--')+1:]
if mode=='missing-pid': command[2]=command[2].replace('echo $$ > "$1";', '')
if mode=='wrong-parent':
 pathlib.Path(command[-1]).write_text(os.environ['CONTROL_UNRELATED_PID'])
else:
 child=subprocess.Popen(command,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 stat=pathlib.Path('/proc/%d/stat'%child.pid).read_text().rsplit(') ',1)[1].split()
 (root/'actual-child.json').write_text(json.dumps({'pid':child.pid,'generation':int(stat[19])}))
while received<2: time.sleep(.02)
out.write_text(json.dumps({'schema':'p11scope/observed-profile/v3','evidence':{'completeness':'PARTIAL','drain_proven':True,'stop_quiescence':{'state':'proven','post_q_events':False,'post_q_discovery':False},'scheduling':{'inter_drain_gap':{'samples':5}},'child_still_running':False}}))
print('p11scope: cleanup incomplete',file=sys.stderr,flush=True)
sys.exit(130)
'''


class KI33ForkTests(unittest.TestCase):
    """KI-33 cgroup-fork KNOWN-FAILING: the exact one-child PARTIAL
    shape on profile-cgroup reports the typed record, never PASS;
    any other shape stays FAIL."""

    CELL = "profile-cgroup"

    @classmethod
    def oracle(cls):
        return runpy.run_path(str(ORACLE))

    @classmethod
    def evidence(cls):
        return {
            "gap_classes": {"observation": {"status": "lossy",
                                            "causes": ["pid_descendant_gaps"]}},
            "skipped": [],
            "modules_skipped": [],
            "completeness": "PARTIAL",
            "verdict_detail": "concrete_gap",
            "pid_descendant_gaps": 1,
            "pid_descendant_gaps_admitted": 1,
        }

    @classmethod
    def expected(cls, attempts=500):
        oracle = cls.oracle()
        return {name: attempts for name in oracle["NAMES"]}

    def test_exact_fork_shape_reports_the_record(self):
        oracle = self.oracle()
        signature = oracle["ki33_fork_signature"](
            self.evidence(), self.CELL, self.expected(), [4242])
        self.assertEqual(signature, {"cell": self.CELL,
                                     "branch": "cgroup_fork_exact_counts"})

    def test_gap_shape_mutations_stay_fail(self):
        oracle = self.oracle()
        base = self.evidence()
        cases = []
        exact = dict(base["gap_classes"]["observation"])
        cases.append(("exact", dict(base, gap_classes={"observation": exact})))
        lossy = dict(exact, status="exact")
        cases.append(("exact-status", dict(base, gap_classes={"observation": lossy})))
        causes = dict(exact, causes=["pid_descendant_gaps", "skipped"])
        cases.append(("extra-cause", dict(base, gap_classes={"observation": causes})))
        cases.append(("skip-row", dict(
            base, skipped=[{"name": "x", "reason": "y"}])))
        cases.append(("module-skip", dict(
            base, modules_skipped=[{"name": "x"}])))
        cases.append(("complete", dict(base, completeness="COMPLETE")))
        cases.append(("two-gaps", dict(base, pid_descendant_gaps=2)))
        cases.append(("unadmitted", dict(base, pid_descendant_gaps_admitted=0)))
        for label, mutated in cases:
            with self.subTest(label):
                seen = oracle["ki33_fork_signature"](
                    mutated, self.CELL, self.expected(), [4242])
                if label == "exact":
                    self.assertIsNotNone(seen)
                else:
                    self.assertIsNone(seen)

    def test_ledger_shape_mutations_stay_fail(self):
        oracle = self.oracle()
        base = self.evidence()
        self.assertIsNone(oracle["ki33_fork_signature"](
            base, self.CELL, self.expected(), []),
            "no child must stay FAIL")
        self.assertIsNone(oracle["ki33_fork_signature"](
            base, self.CELL, self.expected(), [4242, 4243]),
            "two children must stay FAIL")
        self.assertIsNone(oracle["ki33_fork_signature"](
            base, self.CELL, self.expected(attempts=499), [4242]),
            "short ledger must stay FAIL")

    def test_other_cells_stay_fail(self):
        oracle = self.oracle()
        base = self.evidence()
        for cell in ("metrics-cgroup", "profile-pid", "system",
                     "counter-counts-system"):
            with self.subTest(cell=cell):
                self.assertIsNone(oracle["ki33_fork_signature"](
                    base, cell, self.expected(), [4242]))


class TraceForkTests(unittest.TestCase):
    """KI-33 trace-cgroup KNOWN-FAILING: the exact one-child PARTIAL
    fork shape reports the typed record after every hard check
    passes; any other shape stays FAIL."""

    CELL = "trace-cgroup"

    @classmethod
    def oracle(cls):
        return runpy.run_path(str(ORACLE))

    @classmethod
    def evidence(cls):
        return {
            "gap_classes": {"observation": {"status": "lossy",
                                            "causes": ["pid_descendant_gaps"]}},
            "skipped": [],
            "modules_skipped": [],
            "completeness": "PARTIAL",
            "verdict_detail": "concrete_gap",
            "pid_descendant_gaps": 1,
            "pid_descendant_gaps_admitted": 1,
        }

    @classmethod
    def expected(cls, attempts=500):
        oracle = cls.oracle()
        return {name: attempts for name in oracle["NAMES"]}

    def test_exact_fork_shape_reports_the_record(self):
        oracle = self.oracle()
        signature = oracle["trace_fork_signature"](
            self.evidence(), self.CELL, self.expected(), [4242])
        self.assertEqual(signature, {"cell": self.CELL,
                                     "branch": "trace_cgroup_fork_exact_counts"})

    def test_gap_shape_mutations_stay_fail(self):
        oracle = self.oracle()
        base = self.evidence()
        exact = dict(base["gap_classes"]["observation"])
        cases = [
            ("exact", dict(base, gap_classes={"observation": dict(exact)})),
            ("exact-status", dict(
                base, gap_classes={"observation": dict(exact, status="exact")})),
            ("extra-cause", dict(base, gap_classes={
                "observation": dict(exact, causes=["pid_descendant_gaps", "skipped"])})),
            ("skip-row", dict(base, skipped=[{"name": "x", "reason": "y"}])),
            ("module-skip", dict(base, modules_skipped=[{"name": "x"}])),
            ("complete", dict(base, completeness="COMPLETE")),
            ("clean-terminal", dict(base, verdict_detail="clean_proven")),
            ("two-gaps", dict(base, pid_descendant_gaps=2)),
            ("unadmitted", dict(base, pid_descendant_gaps_admitted=0)),
        ]
        for label, mutated in cases:
            with self.subTest(label):
                seen = oracle["trace_fork_signature"](
                    mutated, self.CELL, self.expected(), [4242])
                if label == "exact":
                    self.assertIsNotNone(seen)
                else:
                    self.assertIsNone(seen)

    def test_ledger_shape_mutations_stay_fail(self):
        oracle = self.oracle()
        base = self.evidence()
        self.assertIsNone(oracle["trace_fork_signature"](
            base, self.CELL, self.expected(), []),
            "no child must stay FAIL")
        self.assertIsNone(oracle["trace_fork_signature"](
            base, self.CELL, self.expected(), [4242, 4243]),
            "two children must stay FAIL")
        self.assertIsNone(oracle["trace_fork_signature"](
            base, self.CELL, self.expected(attempts=499), [4242]),
            "short ledger must stay FAIL")

    def test_other_cells_stay_fail(self):
        oracle = self.oracle()
        base = self.evidence()
        for cell in ("trace-pid", "mt-trace", "mt-system-trace",
                     "profile-cgroup"):
            with self.subTest(cell=cell):
                self.assertIsNone(oracle["trace_fork_signature"](
                    base, cell, self.expected(), [4242]))

    def test_honest_shape_raises_the_typed_record(self):
        # End of trace_judge: the honest fork disclosure raises
        # KnownFailing only after the drain, terminal, truncation,
        # loss-identity and aggregate checks all pass.
        oracle = self.oracle()
        stream = self.honest_stream()
        with self.assertRaises(oracle["KnownFailing"]) as caught:
            oracle["trace_judge"](stream, self.expected(),
                                  cell=self.CELL,
                                  workload_children=[4242])
        self.assertEqual(caught.exception.signature,
                         {"cell": self.CELL,
                          "branch": "trace_cgroup_fork_exact_counts"})
        self.assertIn("KNOWN-FAILING (KI-33)", caught.exception.detail)

    def test_hard_failures_precede_the_record(self):
        # Each hard contradiction on the honest shape fails with its
        # own detail, never the record and never the gap text. (A
        # wrong terminal never opens the gate at all: the arm pins
        # PARTIAL/concrete_gap, covered by the mutation twins above.)
        oracle = self.oracle()
        cases = [
            ("drain-unproven", {"drain_proven": False}, None,
             "trace drain unproven"),
            ("final-drain-unproven", {"final_drain": False}, None,
             "trace final drain unproven"),
            ("stats-differ", None, {"stats_returned": 999},
             "trace loss identity broken"),
        ]
        for label, update, counts, message in cases:
            with self.subTest(label):
                stream = self.honest_stream(update, **(counts or {}))
                with self.assertRaisesRegex(oracle["EvidenceError"], message):
                    oracle["trace_judge"](stream, self.expected(),
                                          cell=self.CELL,
                                          workload_children=[4242])

    @classmethod
    def honest_stream(cls, evidence_update=None, **counts):
        oracle = cls.oracle()
        names = oracle["NAMES"]
        lines = ["CAPTURE privacy=allowlisted"]
        seq = 0
        for name in names:
            for _ in range(500):
                seq += 1
                lines.append(
                    f"00:00:{seq // 60:02d}.{seq % 60:06d} pid 123 tid 456 "
                    f"{name} -> CKR_OK 1.0us")
        total = 500 * len(names)
        evidence = {key: 0 for key in oracle["LOSS_COUNTERS"]}
        evidence.update({
            "coverage_retired_slots": 0,
            "gap_classes": {"observation": {"status": "lossy",
                                            "causes": ["pid_descendant_gaps"]}},
            "skipped": [],
            "modules_skipped": [],
            "drain_proven": True, "final_drain": True,
            "completeness": "PARTIAL", "verdict_detail": "concrete_gap",
            "pid_descendant_gaps": 1, "pid_descendant_gaps_admitted": 1,
            "trace_truncated": False, "semantic_capture_failures": 0,
            "event_loss": 0})
        evidence.update(evidence_update or {})
        stats = {"stats_entered": total, "stats_returned": total,
                 "raw_calls": total}
        stats.update(counts)
        lines.append("COUNT_EVIDENCE " + json.dumps(stats))
        lines.append("EVIDENCE " + json.dumps(evidence))
        return "\n".join(lines) + "\n"


class SingleRecordTests(unittest.TestCase):
    """One record mint: the oracle emits expected-failure from exactly
    one site (the KnownFailing handler), and every KnownFailing raise
    carries a computed typed signature, never an inline literal."""

    def test_expected_failure_minted_once(self):
        text = ORACLE.read_text(encoding="utf-8")
        self.assertEqual(text.count('"expected-failure"'), 1)

    def test_known_failing_raises_carry_computed_signatures(self):
        tree = ast.parse(ORACLE.read_text(encoding="utf-8"))
        raises = [node for node in ast.walk(tree)
                  if isinstance(node, ast.Raise)
                  and isinstance(node.exc, ast.Call)
                  and getattr(node.exc.func, "id", "") == "KnownFailing"]
        # ki47 burst, ki33 profile fork, ki33 trace fork, rocky F1: a
        # fifth arm updates this pin by review.
        self.assertEqual(len(raises), 4)
        for node in raises:
            first = node.exc.args[0]
            self.assertIsInstance(first, ast.Name,
                                  "KnownFailing must carry a computed signature")


class RockyF1Tests(unittest.TestCase):
    """Rocky F1 carve-out (controller ruling fix1): the exact fanotify-
    unavailable shape on the system-scope profile cells files the typed
    rocky-f1 record under --allow-rocky-f1-gap after every later check
    passes, never PASS; any other shape, or the shape without the flag,
    stays FAIL. Fixtures are the two real F1 records from the rocky CI
    leg; end-to-end cases graft the shape onto the passing builders so
    every downstream check runs against otherwise-valid evidence."""

    FIXTURES = ROOT / "tests/fixtures/public-cli-rocky-f1"
    RUN_ID = "rocky-f1-test-run"

    F1_DETAIL = "lossy or unknown observation gap class"
    KNOWN_GAP = "KNOWN-GAP (rocky-f1): "

    @classmethod
    def oracle(cls):
        return runpy.run_path(str(ORACLE))

    @classmethod
    def real(cls, cell):
        return json.loads((cls.FIXTURES / (cell + ".json")).read_text(encoding="utf-8"))

    @classmethod
    def inputs(cls, cell):
        if cell == "system":
            report, ledger, receipt = inputs(system=True)
        else:
            report, ledger, receipt = inputs_mt_system()
        receipt["cell"] = cell
        return report, ledger, receipt

    @classmethod
    def graft_f1(cls, report):
        oracle = cls.oracle()
        report["evidence"]["gap_classes"]["observation"] = {
            "status": "lossy", "causes": ["skipped"]}
        report["evidence"]["skipped"] = [dict(oracle["LEARNED_UNAVAILABLE_SKIP"])]
        report["evidence"].update(completeness="PARTIAL",
                                  verdict_detail="concrete_gap")
        return report

    @classmethod
    def record(cls, cell):
        return {"cell": cell, "branch": "rocky_f1_known_gap", "lane": "profile",
                "mode": "profile", "known_gap": "rocky_f1",
                "all_other_checks": "pass"}

    def run_f1(self, cell, mutate=None, *, flag=True, want=1, shape=True):
        report, ledger, receipt = self.inputs(cell)
        if shape:
            self.graft_f1(report)
        if mutate:
            mutate(report, ledger, receipt)
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            paths = {}
            for key, value in (("report", report), ("receipt", receipt)):
                paths[key] = tmp / key
                paths[key].write_text(json.dumps(value))
            paths["ledger"] = tmp / "ledger"
            paths["ledger"].write_text("\n".join(ledger) + "\n")
            sidecar = tmp / "sidecar.json"
            args = [sys.executable, "-I", str(ORACLE),
                    "--cell", cell, *sum((["--" + key, str(path)]
                                         for key, path in paths.items()), []),
                    "--known-failing-sidecar", str(sidecar),
                    "--run-id", self.RUN_ID]
            if flag:
                args.append("--allow-rocky-f1-gap")
            proc = subprocess.run(args, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, want, proc.stdout + proc.stderr)
            result = json.loads(proc.stdout)
            self.assertEqual(result["cell"], cell)
            self.assertEqual(result["pass"], want == 0)
            body = (json.loads(sidecar.read_text(encoding="utf-8"))
                    if sidecar.is_file() else None)
        return result, body

    def test_f1_skip_matches_the_producer(self):
        oracle = self.oracle()
        skip = oracle["LEARNED_UNAVAILABLE_SKIP"]
        self.assertEqual(set(skip), {"name", "reason"})
        self.assertEqual(skip["name"], producer_const("LEARNED_SKIP_SUBJECT"))
        self.assertEqual(skip["reason"], producer_const("LEARNED_UNAVAILABLE_REASON"))

    def test_real_f1_evidence_reports_the_record(self):
        oracle = self.oracle()
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                evidence = self.real(cell)["evidence"]
                self.assertEqual(oracle["rocky_f1_gap_signature"](evidence, cell),
                                 self.record(cell))

    def test_exact_f1_shape_files_the_record(self):
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                result, body = self.run_f1(cell)
                self.assertEqual(result["qualification"], "expected-failure")
                self.assertTrue(result["detail"].startswith(self.KNOWN_GAP),
                                result["detail"])
                self.assertEqual(result["run_id"], self.RUN_ID)
                self.assertNotIn("proof", result)
                self.assertEqual(body, {"cell": cell, "run_id": self.RUN_ID,
                                        "signature": self.record(cell)})

    def test_shape_without_flag_stays_first_error(self):
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                result, body = self.run_f1(cell, flag=False)
                self.assertEqual(result["qualification"], "failed")
                self.assertEqual(result["detail"], self.F1_DETAIL)
                self.assertIsNone(body)

    def test_exact_cell_never_files_a_record(self):
        # The flag converts nothing that already passes: an exact
        # observation with the flag still qualifies (and mints no
        # sidecar), so a fixed F1 reads as an unexpected pass
        # downstream, never a silent re-file.
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                result, body = self.run_f1(cell, flag=True, want=0, shape=False)
                self.assertEqual(result["qualification"], "owned-provider-counts")
                self.assertIsNone(body)

    def test_flag_must_be_true_not_truthy(self):
        # The gate reads `is True` (the CI-GAP-1 precedent): a truthy
        # non-True value never opens it.
        oracle = self.oracle()
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                report, ledger, receipt = self.inputs(cell)
                self.graft_f1(report)
                with self.assertRaisesRegex(oracle["EvidenceError"], "observation gap class"):
                    oracle["judge"](json.dumps(report), "\n".join(ledger) + "\n",
                                    receipt, cell, allow_rocky_f1_gap=1)

    def test_devin_retired_slot_kills_the_record(self):
        # Devin probe field 1: counting coverage retired mid-capture.
        # The mt-system retirement gate fires; `system` has no
        # retirement gate, so the terminal verdict recompute refuses
        # the retired slot there. Neither mints a record.
        result, body = self.run_f1(
            "mt-system",
            lambda d, l, r: d["evidence"].update(coverage_retired_slots=1))
        self.assertEqual(result["qualification"], "failed")
        self.assertIn("counting coverage retired mid-capture", result["detail"])
        self.assertIsNone(body)
        result, body = self.run_f1(
            "system",
            lambda d, l, r: d["evidence"].update(coverage_retired_slots=1))
        self.assertEqual(result["qualification"], "failed")
        self.assertIn("gap_classes disagree with the counters", result["detail"])
        self.assertIsNone(body)

    def test_devin_empty_discovery_kills_the_record(self):
        # Devin probe field 2, literal: an empty discovery list adds a
        # discovery cause the terminal verdict recompute refuses.
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                result, body = self.run_f1(
                    cell, lambda d, l, r: d["evidence"].update(discovery=[]))
                self.assertEqual(result["qualification"], "failed")
                self.assertIn("gap_classes disagree with the counters",
                              result["detail"])
                self.assertIsNone(body)

    def test_foreign_discovery_kills_the_record_at_admission(self):
        # Devin probe field 2, admitted past the recompute: a nonempty
        # discovery that never admits the owned provider fails at the
        # provider admission check, proving it runs under the flag.
        def foreign(d, l, r):
            d["evidence"]["discovery"] = [
                dict(FOREIGN, path="/foreign.so", tables=[{}])]
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                result, body = self.run_f1(cell, foreign)
                self.assertEqual(result["qualification"], "failed")
                self.assertIn("owned provider not admitted", result["detail"])
                self.assertIsNone(body)

    def test_devin_empty_functions_kills_the_record(self):
        # Devin probe field 3: no function rows means no owned
        # physical targets to count against the ledger.
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                result, body = self.run_f1(
                    cell, lambda d, l, r: d.update(functions=[]))
                self.assertEqual(result["qualification"], "failed")
                self.assertIn("missing owned physical target", result["detail"])
                self.assertIsNone(body)

    def test_corrupt_lane_or_mode_kills_the_record(self):
        # The pre-gate lane/mode pin fires before the allowance is
        # even read: a metrics-lane report never mints a profile
        # record.
        for cell in ("system", "mt-system"):
            for label, mutate in (
                    ("lane", lambda d, l, r: d.update(lane="metrics")),
                    ("capture-mode",
                     lambda d, l, r: d["capture"].update(mode="metrics"))):
                with self.subTest(cell=cell, field=label):
                    result, body = self.run_f1(cell, mutate)
                    self.assertEqual(result["qualification"], "failed")
                    self.assertIn("report lane or capture mode differs",
                                  result["detail"])
                    self.assertIsNone(body)

    def test_halted_kernel_kills_the_record(self):
        # Kernel control runs under the flag: a halted capture, or
        # kernel loss counters, fail instead of filing.
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell, field="capture_halted"):
                result, body = self.run_f1(
                    cell, lambda d, l, r: d["evidence"]["kernel_control"].update(
                        capture_halted=True))
                self.assertEqual(result["qualification"], "failed")
                self.assertIn("kernel capture halted or unknown",
                              result["detail"])
                self.assertIsNone(body)
            with self.subTest(cell=cell, field="owner_admission_failures"):
                result, body = self.run_f1(
                    cell, lambda d, l, r: d["evidence"]["kernel_control"].update(
                        owner_admission_failures=1))
                self.assertEqual(result["qualification"], "failed")
                self.assertIn("kernel loss or unknown", result["detail"])
                self.assertIsNone(body)

    def test_broken_terminal_authority_kills_the_record(self):
        # Terminal authority runs under the flag: a misshapen
        # interface selection fails there, not at the gap gate.
        def unshape(d, l, r):
            del d["evidence"]["interface_selection"]["tuples"]
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                result, body = self.run_f1(cell, unshape)
                self.assertEqual(result["qualification"], "failed")
                self.assertIn("interface_selection", result["detail"])
                self.assertIsNone(body)

    def test_deficient_owned_count_kills_the_record(self):
        # Exact owned counts run under the flag: a count the ledger
        # contradicts fails instead of filing.
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                def short(d, l, r):
                    d["functions"][0]["calls"] -= 1
                result, body = self.run_f1(cell, short)
                self.assertEqual(result["qualification"], "failed")
                self.assertIn("owned target count differs", result["detail"])
                self.assertIsNone(body)

    def test_inexact_gap_shape_files_no_record(self):
        # The allowance is the exact arm only: any deviation in the
        # gap shape fails at the gap gate (loss counters fail earlier
        # at their own pre-gate pin), never a record.
        oracle = self.oracle()
        first_use = dict(oracle["LEARNED_FIRST_USE_SKIP"])
        disabled = {"name": producer_const("LEARNED_SKIP_SUBJECT"),
                    "reason": producer_const("LEARNED_DISABLED_REASON")}
        cases = [
            ("exact-status",
             lambda d, l, r: d["evidence"]["gap_classes"]["observation"].update(
                 status="exact"),
             self.F1_DETAIL),
            ("extra-skip",
             lambda d, l, r: d["evidence"]["skipped"].append(dict(first_use)),
             self.F1_DETAIL),
            ("modules-skipped",
             lambda d, l, r: d["evidence"].update(modules_skipped=["libx.so"]),
             self.F1_DETAIL),
            ("descendant-gaps",
             lambda d, l, r: d["evidence"].update(pid_descendant_gaps=1),
             self.F1_DETAIL),
            ("extra-cause",
             lambda d, l, r: d["evidence"]["gap_classes"]["observation"].update(
                 causes=["skipped", "pid_descendant_gaps"]),
             self.F1_DETAIL),
            ("first-use-row",
             lambda d, l, r: d["evidence"].update(skipped=[first_use]),
             self.F1_DETAIL),
            ("disabled-row",
             lambda d, l, r: d["evidence"].update(skipped=[disabled]),
             self.F1_DETAIL),
            ("event-loss",
             lambda d, l, r: d["evidence"].update(event_loss=1),
             "loss or unknown event_loss"),
        ]
        for cell in ("system", "mt-system"):
            for label, mutate, detail in cases:
                with self.subTest(cell=cell, shape=label):
                    result, body = self.run_f1(cell, mutate)
                    self.assertEqual(result["qualification"], "failed")
                    # The gap detail stands alone, or with the
                    # multi-skip refusal note naming the failed fact.
                    self.assertTrue(result["detail"] == detail
                                    or result["detail"].startswith(detail + "; "),
                                    result["detail"])
                    self.assertIsNone(body)

    def test_shape_rejects_loss_and_untyped_evidence(self):
        # The shape restates the pre-gate loss pin (defense in depth:
        # a lossy counter never mints a record even if it reached the
        # shape), and untyped evidence never mints one either.
        oracle = self.oracle()
        base = self.real("system")["evidence"]
        for key in oracle["LOSS_COUNTERS"]:
            with self.subTest(counter=key):
                mutated = copy.deepcopy(base)
                mutated[key] = 1
                self.assertIsNone(
                    oracle["rocky_f1_gap_signature"](mutated, "system"))
        for bad in (None, [], "lossy", 0):
            with self.subTest(evidence=repr(bad)):
                self.assertIsNone(
                    oracle["rocky_f1_gap_signature"](bad, "system"))

    def test_shape_is_profile_system_cells_only(self):
        # Scope, mode and smoke guards: the shape never matches a
        # metrics cell, a smoke cell, or a non-system scope, so the
        # flag is inert there.
        oracle = self.oracle()
        evidence = self.real("system")["evidence"]
        for cell in ("mt-system-metrics", "mt-system-trace", "run-short",
                     "profile-pid", "metrics-pid", "profile-cgroup",
                     "counter-counts-system", "select-endpoint-system"):
            with self.subTest(cell=cell):
                self.assertIsNone(
                    oracle["rocky_f1_gap_signature"](evidence, cell))
        # The two carved cells match on the real evidence (pinned
        # end to end by test_real_f1_evidence_reports_the_record).
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                self.assertEqual(
                    oracle["rocky_f1_gap_signature"](evidence, cell),
                    self.record(cell))


class SignalCustodyTests(unittest.TestCase):
    def control(self, mode, want, *, local_output=False):
        with tempfile.TemporaryDirectory() as raw:
            tmp=Path(raw);observer=tmp/'observer';out=tmp/'out';out.mkdir()
            observer.write_text(FAKE_SIGNAL_PARENT);observer.chmod(0o700)
            sentinel=subprocess.Popen([sys.executable,'-I','-c','import time; time.sleep(20)'])
            env=dict(os.environ,CONTROL_SIGNAL_MODE=mode,CONTROL_UNRELATED_PID=str(sentinel.pid),
                     RUNUID=str(os.getuid()),RUNGID=str(os.getgid()),CONTROL_OUT=str(out))
            local=tmp/'local disk';local.mkdir(mode=0o700)
            if local_output: env['P11SCOPE_LOCAL_OUTPUT_ROOT']=str(local)
            try:
                args=['bash',str(SHELL),'--control-second-sigint',str(observer),str(out)]
                proc=subprocess.run(args,env=env,text=True,capture_output=True,timeout=9)
                self.assertEqual(proc.returncode,want,proc.stdout+proc.stderr)
                rows=[json.loads(line) for line in (out/'results.jsonl').read_text().splitlines()]
                self.assertEqual(len(rows),1,rows)
                self.assertEqual(rows[0]['cell'],'second-sigint')
                self.assertEqual(rows[0]['pass'],want==0)
                if local_output:
                    selected=Path(json.loads((out/'selected-output.json').read_text()))
                    self.assertTrue(selected.is_relative_to(local))
                    self.assertEqual((out/'sigint2.json').read_bytes(), selected.read_bytes())
                self.assertIsNone(sentinel.poll(),'cleanup killed the unrelated sentinel')
                path=out/'actual-child.json'
                if path.exists():
                    child=json.loads(path.read_text())
                    self.assertFalse(self.running(child),'authenticated child survived runner cleanup')
            finally:
                path=out/'actual-child.json'
                if path.exists():
                    child=json.loads(path.read_text())
                    if self.running(child): os.kill(child['pid'],9)
                path=out/'signal-parent.json'
                if path.exists():
                    parent=json.loads(path.read_text())
                    if self.running(parent): os.kill(parent['pid'],9)
                sentinel.terminate();sentinel.wait(timeout=2)

    @staticmethod
    def running(child):
        try:
            stat=Path('/proc/%d/stat'%child['pid']).read_text().rsplit(') ',1)[1].split()
            return int(stat[19])==child['generation'] and stat[0]!='Z'
        except FileNotFoundError:
            return False

    def test_r3_delayed_child_pid_has_bounded_owned_cleanup(self):
        self.control('delayed',0)

    def test_guest_signal_output_copies_bytes_after_owned_cleanup(self):
        self.control('delayed',0,local_output=True)

    def test_r3_missing_child_pid_fails_without_leaking_owned_child(self):
        self.control('missing-pid',1)

    def test_r3_wrong_parent_pid_fails_and_preserves_unrelated_process(self):
        self.control('wrong-parent',1)


def private_dir(base):
    """The invocation's one private producer-output directory under base
    (scripts/qualify-public-cli.sh setup_local_output)."""
    found = [path for path in base.iterdir() if path.name.startswith("run-")]
    if len(found) != 1 or not found[0].is_dir() or found[0].is_symlink():
        raise AssertionError("expected one private run-* directory in %s, found %r" % (base, found))
    return found[0]


# The typed records a failed control leaves behind (controller r11: a
# once-seen load failure must keep its evidence for diagnosis).
FAILURE_RECORDS = ("results.jsonl", "summary.txt", "selected-output.json", "readiness-before-release.json")
FAILURE_SUFFIXES = (".verdict.json", ".receipt.json", ".stderr", ".wl", ".stamp")


def save_failure_records(test, out):
    dest = Path(os.environ.get("TMPDIR") or tempfile.gettempdir()) / (
        "oracle-fail-%s-%d" % (test.id().rsplit(".", 1)[-1], os.getpid()))
    dest.mkdir(parents=True, exist_ok=True)
    for path in sorted(out.rglob("*")):
        if path.is_file() and not path.is_symlink() and (
                path.name in FAILURE_RECORDS or path.name.endswith(FAILURE_SUFFIXES)):
            target = dest / path.relative_to(out)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    return dest


class ShellControls(unittest.TestCase):
    def control(self, mode, want, cell="profile-pid", *, unrelated=False, local_output=False):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fixture, observer, module = [tmp / p for p in ("fixture", "observer", "module")]
            fixture.write_text(FAKE_FIXTURE); observer.write_text(FAKE_OBSERVER)
            fixture.chmod(0o700); observer.chmod(0o700); module.write_text("independent provider")
            out = tmp / "out"; out.mkdir()
            if mode == "stale-output":
                (out / "profile-pid.stderr").write_text("p11scope: capturing: stale\n")
                (out / "profile-pid.json").write_text(json.dumps(inputs()[0]))
                (out / "profile-pid.wl").write_text("READY pid=123\n" + inputs()[1][-1])
            report = inputs(system=cell == "system")[0]
            if mode == "unproven-drain":
                report["evidence"]["drain_proven"] = False
            template=tmp / "report-template.json";template.write_text(json.dumps(report))
            local = tmp / "local disk"; local.mkdir(mode=0o700)
            env = dict(os.environ, CONTROL_MODE=mode, CONTROL_CELL=cell, MODULE=str(module),
                       ITERS="500" if cell == "system" else "7", CONTROL_REPORT=str(template),
                       CONTROL_OUT=str(out))
            env.pop("P11SCOPE_LOCAL_OUTPUT_ROOT", None)
            if local_output: env["P11SCOPE_LOCAL_OUTPUT_ROOT"] = str(local)
            sentinel = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(20)"]) if unrelated else None
            try:
                proc = subprocess.run(["bash", str(SHELL), "--control-gated", str(observer),
                                       str(out), str(fixture), cell], env=env, text=True,
                                      capture_output=True, timeout=8)
                try:
                    self.check_control(proc, mode, want, cell, out, local, module, sentinel, local_output)
                except AssertionError as error:
                    dest = save_failure_records(self, out)
                    if local_output:
                        save_failure_records(self, local)
                    raise AssertionError("%s\nfailure records: %s" % (error, dest)) from error
            finally:
                if sentinel is not None:
                    sentinel.terminate(); sentinel.wait(timeout=2)
                # Only direct fake fixture/observer children created by this case.
                for name in ("fixture.pid", "observer.pid"):
                    path = out / name
                    if path.exists():
                        try: os.kill(int(path.read_text()), 9)
                        except ProcessLookupError: pass

    def check_control(self, proc, mode, want, cell, out, local, module, sentinel, local_output):
        self.assertEqual(proc.returncode, want, proc.stdout + proc.stderr)
        rows = [json.loads(s) for s in (out / "results.jsonl").read_text().splitlines()]
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0]["cell"], cell)
        self.assertEqual(rows[0]["pass"], want == 0)
        if sentinel is not None:
            self.assertIsNone(sentinel.poll(), "runner cleanup killed an unrelated process")
        if mode in ("never-ready", "exits-before-ready", "stale-output", "wrong-ready-pid"):
            self.assertFalse((out / "released").exists())
        if cell == "system" and (out / "observer-argv.json").exists():
            argv = json.loads((out / "observer-argv.json").read_text())
            self.assertNotIn("--pid", argv)
            self.assertEqual(argv, ["profile", "--system", "--module", str(module),
                                    "--duration", "25", "-o", str(private_dir(out) / "system.json")])
        if want == 0 or mode in ("missing-ledger", "unproven-drain"):
            self.assertTrue((out / "released").exists())
            self.assertIs(json.loads((out / "readiness-before-release.json").read_text()), True)
        if want == 0:
            if cell == "system":
                ledger = [json.loads(line[7:]) for line in (out / "system.wl").read_text().splitlines()
                          if line.startswith("LEDGER ")]
                self.assertEqual(len(ledger), 1)
                self.assertIs(ledger[0]["complete"], True)
                self.assertEqual([(row["name"], row["attempts"], row["successful"])
                                  for row in ledger[0]["functions"]], [(name, 500, 500) for name in NAMES])
                receipt = json.loads((out / "system.receipt.json").read_text())
                self.assertEqual((receipt["observer_exit"], receipt["workload_exit"]), (0, 0))
                self.assertTrue(receipt["workload_ready"] and receipt["capture_ready"] and receipt["gate_released"])
                self.assertIs(json.loads((out / "system.json").read_text())["evidence"]["drain_proven"], True)
            if not local_output:
                selected = Path(json.loads((out / "selected-output.json").read_text()))
                self.assertEqual(selected, private_dir(out) / (cell + ".json"))
                self.assertEqual(list(local.iterdir()), [])
        if local_output:
            selected = Path(json.loads((out / "selected-output.json").read_text()))
            self.assertTrue(selected.is_relative_to(local), "product output did not use the local disk root")
            self.assertEqual(selected, private_dir(local) / (cell + ".json"))
            self.assertFalse(selected.is_relative_to(out))
            self.assertEqual(json.loads((out / (cell + ".json")).read_text())["schema"], "p11scope/observed-profile/v3")
        for name in ("fixture.pid", "observer.pid"):
            path = out / name
            if path.exists():
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(path.read_text()), 0)

    def test_a_failed_control_saves_its_typed_records(self):
        # A wrong expectation stands in for a load failure: the message
        # names the folder holding this control's records.
        with self.assertRaises(AssertionError) as raised:
            self.control("healthy", 1, local_output=True)
        message = str(raised.exception)
        self.assertIn("failure records: ", message)
        dest = Path(message.rsplit("failure records: ", 1)[1].strip())
        try:
            rows = [json.loads(line) for line in (dest / "results.jsonl").read_text().splitlines()]
            self.assertEqual([(row["cell"], row["pass"]) for row in rows], [("profile-pid", True)])
            self.assertTrue((dest / "profile-pid.receipt.json").is_file())
            self.assertTrue((dest / "selected-output.json").is_file())
        finally:
            shutil.rmtree(dest, ignore_errors=True)

    def test_ready_completed_ledger_control(self):
        self.control("healthy", 0)

    def test_system_control_uses_strict_argv_and_500_call_ledgers(self):
        self.control("healthy", 0, "system", unrelated=True)

    def test_system_capture_spawns_no_runner_subprocesses(self):
        # A system-scope capture counts every ambient process exit as a
        # descendant gap, so the runner must poll the capture window with
        # shell builtins only: no sleep/grep/touch while the observer runs.
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fixture, observer, module = [tmp / p for p in ("fixture", "observer", "module")]
            fixture.write_text(FAKE_FIXTURE); observer.write_text(FAKE_OBSERVER)
            fixture.chmod(0o700); observer.chmod(0o700); module.write_text("independent provider")
            out = tmp / "out"; out.mkdir()
            template = tmp / "report-template.json"
            template.write_text(json.dumps(inputs(system=True)[0]))
            shims = tmp / "shims"; shims.mkdir()
            log = tmp / "shim.log"
            for name in ("sleep", "grep", "touch"):
                real = shutil.which(name)
                self.assertIsNotNone(real, "test host lacks " + name)
                (shims / name).write_text(
                    "#!/bin/bash\necho \"CALL %s $*\" >> \"$SHIM_LOG\"\nexec \"%s\" \"$@\"\n" % (name, real))
                (shims / name).chmod(0o755)
            env = dict(os.environ, CONTROL_MODE="healthy", CONTROL_CELL="system", MODULE=str(module),
                       ITERS="500", CONTROL_REPORT=str(template), CONTROL_OUT=str(out),
                       SHIM_LOG=str(log), PATH=str(shims) + ":" + os.environ["PATH"])
            env.pop("P11SCOPE_LOCAL_OUTPUT_ROOT", None)
            proc = subprocess.run(["bash", str(SHELL), "--control-gated", str(observer),
                                   str(out), str(fixture), "system"],
                                  env=env, text=True, capture_output=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            try:
                lines = log.read_text().splitlines()
            finally:
                for name in ("fixture.pid", "observer.pid"):
                    path = out / name
                    if path.exists():
                        try: os.kill(int(path.read_text()), 9)
                        except ProcessLookupError: pass
            self.assertIn("OBSERVER_START", lines)
            self.assertIn("OBSERVER_EXIT", lines)
            window = lines[lines.index("OBSERVER_START") + 1:lines.index("OBSERVER_EXIT")]
            calls = [line for line in window if line.startswith("CALL ")]
            self.assertEqual(calls, [], "runner spawned subprocesses during the system capture")

    def test_system_census_lifecycle_binds_window_and_trees(self):
        # Ambient-burst lane: a healthy CONTROL system cell leaves a
        # complete census (header bound to the launched workload, both
        # window markers, the observer and harness lines, trailer) for
        # the oracle.
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            fixture, observer, module = [tmp / p for p in ("fixture", "observer", "module")]
            fixture.write_text(FAKE_FIXTURE); observer.write_text(FAKE_OBSERVER)
            fixture.chmod(0o700); observer.chmod(0o700); module.write_text("independent provider")
            out = tmp / "out"; out.mkdir()
            template = tmp / "report-template.json"
            template.write_text(json.dumps(inputs(system=True)[0]))
            env = dict(os.environ, CONTROL_MODE="healthy", CONTROL_CELL="system", MODULE=str(module),
                       ITERS="500", CONTROL_REPORT=str(template), CONTROL_OUT=str(out))
            env.pop("P11SCOPE_LOCAL_OUTPUT_ROOT", None)
            proc = subprocess.Popen(["bash", str(SHELL), "--control-gated", str(observer),
                                     str(out), str(fixture), "system"],
                                    env=env, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = proc.communicate(timeout=30)
            try:
                self.assertEqual(proc.returncode, 0, stdout + stderr)
                census = [json.loads(line) for line in (out / "system.census.jsonl").read_text().splitlines()
                          if line.strip()]
                kinds = [row["type"] for row in census]
                self.assertEqual(kinds[0], "header")
                self.assertIn("trailer", kinds)
                self.assertEqual(kinds[-2:], ["observer", "harness"])
                receipt = json.loads((out / "system.receipt.json").read_text())
                self.assertEqual(census[0]["schema"], "p11scope/system-cell-census/v1")
                self.assertEqual(census[0]["workload_pid"], receipt["launched_pid"])
                markers = [row["name"] for row in census if row["type"] == "marker"]
                self.assertEqual(markers, ["capturing", "settled"])
                observers = [row["pid"] for row in census if row["type"] == "observer"]
                self.assertEqual(observers, [int((out / "observer.pid").read_text())])
                harness = [row["pid"] for row in census if row["type"] == "harness"]
                self.assertEqual(harness, [proc.pid])
            finally:
                for name in ("fixture.pid", "observer.pid"):
                    path = out / name
                    if path.exists():
                        try: os.kill(int(path.read_text()), 9)
                        except ProcessLookupError: pass

    def test_system_never_ready_fails_without_release(self):
        self.control("never-ready", 1, "system")

    def test_system_observer_exit_before_ready_fails_without_release(self):
        self.control("exits-before-ready", 1, "system")

    def test_system_missing_ledger_fails_with_owned_cleanup(self):
        self.control("missing-ledger", 1, "system", unrelated=True)

    def test_system_wrong_ready_pid_fails_without_release(self):
        self.control("wrong-ready-pid", 1, "system")

    def test_system_unproven_drain_fails_with_owned_cleanup(self):
        self.control("unproven-drain", 1, "system")

    def test_guest_output_redirects_then_restores_verified_bytes(self):
        self.control("healthy", 0, local_output=True)

    FIFO_REFUSAL = ("p11scope: output PATH exists and is a FIFO; refusing to replace it (-o publishes "
                    "the report by renaming a new file over that name). Name a new or regular file, "
                    "or leave out -o to write no report file")

    def test_guest_output_redirect_preserves_fifo_refusal(self):
        self.fifo_refusal(self.FIFO_REFUSAL, True)

    def test_fifo_refusal_needs_the_exact_full_line(self):
        # A fragment, another prefix or a repeated line is not the refusal.
        for message in ("output PATH exists and is a FIFO; refusing to replace it",
                        "p11scope: output PATH exists and is a FIFO; refusing to replace it",
                        "warning: " + self.FIFO_REFUSAL,
                        self.FIFO_REFUSAL + "\n" + self.FIFO_REFUSAL):
            with self.subTest(message=message[:40]):
                self.fifo_refusal(message, False)

    def fifo_refusal(self, message, passed):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);out=root/'out';out.mkdir();local=root/'local';local.mkdir(mode=0o700)
            fixture=root/'fixture'
            fixture.write_text('#!/usr/bin/python3\nimport os,signal,time\nprint("READY pid=%d"%os.getpid(),flush=True)\nsignal.signal(signal.SIGTERM,lambda a,b:exit(0))\nwhile True: time.sleep(.02)\n')
            fixture.chmod(0o755)
            observer=root/'observer'
            observer.write_text('#!/usr/bin/python3\nimport json,os,pathlib,stat,sys\nMESSAGE='+repr(message)+'\np=pathlib.Path(sys.argv[sys.argv.index("-o")+1])\npathlib.Path(os.environ["CONTROL_OUT"],"selected-output.json").write_text(json.dumps(str(p)))\nif stat.S_ISFIFO(p.stat().st_mode):\n print(MESSAGE.replace("PATH",str(p)),file=sys.stderr);sys.exit(1)\np.write_text("{}");sys.exit(0)\n')
            observer.chmod(0o755)
            env=dict(os.environ,CONTROL_OUT=str(out),P11SCOPE_LOCAL_OUTPUT_ROOT=str(local))
            result=subprocess.run(['bash',str(SHELL),'--control-fifo',str(observer),str(out),str(fixture)],
                                  env=env,text=True,capture_output=True,timeout=5)
            self.assertEqual(result.returncode,0 if passed else 1,result.stdout+result.stderr)
            rows=[json.loads(line) for line in (out/'results.jsonl').read_text().splitlines()]
            self.assertEqual([(row['cell'],row['pass']) for row in rows],[('fifo-refused',passed)])
            self.assertTrue(stat.S_ISFIFO((out/'fifo').stat().st_mode))
            self.assertEqual(json.loads((out/'selected-output.json').read_text()),str(out/'fifo'))
            # The refused capture published nothing: the local root holds
            # only this invocation's empty private directory.
            self.assertEqual(list(local.iterdir()),[private_dir(local)])
            self.assertEqual(list(private_dir(local).iterdir()),[])

    def test_never_ready_fails_without_release(self):
        self.control("never-ready", 1)

    def test_observer_exit_before_ready_fails_without_release(self):
        self.control("exits-before-ready", 1)

    def test_missing_ledger_fails(self):
        self.control("missing-ledger", 1)

    def test_stale_output_cannot_release_gate(self):
        self.control("stale-output", 1)

    def test_wrong_workload_ready_pid_fails_without_release(self):
        self.control("wrong-ready-pid", 1)

    def test_mt_ready_and_completed_ledger_with_workload_already_exited(self):
        self.control("healthy", 0, "mt-exact")

    def test_mt_never_ready_fails_without_release(self):
        self.control("never-ready", 1, "mt-exact")

    def test_cleanup_is_bounded_when_observer_ignores_term(self):
        self.control("ignore-term", 1)

    def test_cleanup_preserves_an_unrelated_process(self):
        self.control("never-ready", 1, unrelated=True)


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
U C_GenerateRandom(U s,unsigned char*b,U n){(void)s;(void)b;(void)n;return getenv("FAIL_RANDOM")?1:0;}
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


class MappedPinTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helper = runpy.run_path(str(PIN))

    def test_real_pin_matches_independent_mapping_and_hash(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "provider"
            content = b"short nonempty held provider"
            path.write_bytes(content)
            want_dev, want_ino = independent_mapping_identity(path)
            result = self.helper["pin"](path)
            self.assertEqual(result["dev"], want_dev)
            self.assertEqual(result["ino"], want_ino)
            self.assertEqual(result["sha256"], hashlib.sha256(content).hexdigest())
            self.assertEqual(result["mapping"]["permissions"], "r--p")
            self.assertEqual(result["mapping"]["file_offset"], 0)
            info = path.stat()
            self.assertEqual(result["file_identity"], {
                "dev": [os.major(info.st_dev), os.minor(info.st_dev)], "ino": info.st_ino,
                "size": len(content), "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns})

    def test_held_fd_rename_and_path_replacement_keeps_original(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "provider"
            old = Path(raw) / "renamed"
            original = b"original provider bytes"
            path.write_bytes(original)
            with path.open("rb") as stream:
                path.rename(old)
                path.write_bytes(b"replacement provider bytes")
                want_dev, want_ino = independent_mapping_identity(old)
                result = self.helper["pin_fd"](stream.fileno())
                self.assertEqual((result["dev"], result["ino"]), (want_dev, want_ino))
                self.assertEqual(result["sha256"], hashlib.sha256(original).hexdigest())
                self.assertNotEqual(result["ino"], path.stat().st_ino)

    def test_empty_and_nonregular_fd_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            empty = Path(raw) / "empty"
            empty.touch()
            for path in (empty, Path(raw)):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    self.helper["pin"](path)

    def test_short_hash_read_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "provider"
            path.write_bytes(b"provider bytes")
            with patch("os.pread", side_effect=[b"short", b""]):
                with self.assertRaisesRegex(ValueError, "short read"):
                    self.helper["pin"](path)

    def test_fd_metadata_change_during_pin_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "provider"
            path.write_bytes(b"original")
            probe = self.helper["mapping_from_fd"]

            def replace_bytes(fd, size):
                anchor = probe(fd, size)
                path.write_bytes(b"modified")
                os.utime(path, ns=(1, 2))
                return anchor

            with patch.dict(self.helper["pin_fd"].__globals__, mapping_from_fd=replace_bytes):
                with self.assertRaisesRegex(ValueError, "changed"):
                    self.helper["pin"](path)

    def test_unmappable_opath_fd_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "provider"
            path.write_bytes(b"provider bytes")
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                with self.assertRaises(OSError):
                    self.helper["pin_fd"](fd)
            finally:
                os.close(fd)

    def test_self_maps_read_or_parse_failure_unmaps_probe(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "provider"
            path.write_bytes(b"provider bytes")
            with path.open("rb") as stream:
                inode = str(os.fstat(stream.fileno()).st_ino)
                for error in (OSError("maps unreadable"), None):
                    with self.subTest(error=error):
                        kwargs = {"side_effect": error} if error else {"return_value": io.StringIO("malformed\n")}
                        with patch("builtins.open", **kwargs), self.assertRaises((OSError, ValueError)):
                            self.helper["mapping_from_fd"](stream.fileno(), path.stat().st_size)
                        rows = [line.split() for line in Path("/proc/self/maps").read_text().splitlines()]
                        self.assertFalse([row for row in rows if row[4] == inode and str(path) in row])

    def test_missing_duplicate_malformed_or_wrong_offset_maps_anchor_refused(self):
        valid = "1000-2000 r--p 00000000 00:23 71 /provider\n"
        bad = ("", valid + valid, "malformed\n", valid.replace("00000000", "00001000"),
               valid.replace(" 71 ", " 72 "), valid.replace("r--p", "r-xp"),
               valid.replace("2000", "1000"), valid.replace("2000", "1001"))
        for text in bad:
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.helper["maps_anchor"](text, 0x1000, 4096, 71)

    def test_valid_maps_anchor_accepts_its_device_without_stat_guess(self):
        anchor = self.helper["maps_anchor"]("1000-2000 r--p 00000000 00:23 71 /provider\n", 0x1000, 4096, 71)
        self.assertEqual(anchor, {"dev": [0, 35], "ino": 71, "file_offset": 0,
                                  "length": 4096, "permissions": "r--p"})


class NativeFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.storage = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls.storage.name)
        source = cls.tmp / "provider.c"; source.write_text(PROVIDER)
        cls.module = cls.tmp / "provider.so"
        subprocess.run(["gcc", "-shared", "-fPIC", "-O0", "-o", str(cls.module), str(source)], check=True)
        # -I serves the shared pkcs11-types.h the fixtures include.
        for name in ("gated", "mt"):
            subprocess.run(["gcc", "-O1", "-I", str(ROOT / "tests/fixtures"),
                            "-o", str(cls.tmp / name),
                            str(ROOT / "tests/fixtures/public-cli" / (name + ".c")),
                            "-ldl", "-lpthread"], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.storage.cleanup()

    def check_ledger(self, proc, names, count=None, *, identity_gate=True):
        targets = [json.loads(line[7:]) for line in proc.stdout.splitlines() if line.startswith("TARGET ")]
        self.assertEqual({row["name"] for row in targets}, set(names), proc.stdout)
        ledgers = [json.loads(line[7:]) for line in proc.stdout.splitlines() if line.startswith("LEDGER ")]
        self.assertEqual(len(ledgers), 1, proc.stdout)
        self.assertTrue(ledgers[0]["complete"])
        self.assertEqual({row["name"] for row in ledgers[0]["functions"]}, set(names))
        mapped_dev, mapped_ino = independent_mapping_identity(self.module)
        symbols = subprocess.run(["nm", "-D", "--defined-only", str(self.module)],
                                 check=True, capture_output=True, text=True).stdout
        addresses = {line.split()[2]: int(line.split()[0], 16) for line in symbols.splitlines()}
        data = self.module.read_bytes()
        # Independent ELF PT_LOAD translation of exported symbol addresses.
        phoff = struct.unpack_from("<Q", data, 32)[0]
        entsize, entries = struct.unpack_from("<HH", data, 54)
        segments = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * entsize) for i in range(entries)]
        for row in targets:
            if identity_gate:
                self.assertEqual(row["dev"], mapped_dev)
                self.assertEqual(row["ino"], mapped_ino)
            address = addresses[row["name"]]
            offsets = [p[2] + address - p[3] for p in segments if p[0] == 1 and p[3] <= address < p[3] + p[5]]
            self.assertEqual(offsets, [row["file_offset"]])
        if count is not None:
            for row in ledgers[0]["functions"]:
                self.assertEqual(row["attempts"], count)
        return ledgers[0]

    def test_gated_independent_targets_and_successful_counts(self):
        proc = subprocess.run([str(self.tmp / "gated"), str(self.module), "3", "0", "-"],
                              capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ledger = self.check_ledger(proc, NAMES, 3)
        self.assertEqual([r["successful"] for r in ledger["functions"]], [3] * 6)

    def test_gated_nonzero_calls_are_not_successful_counts(self):
        proc = subprocess.run([str(self.tmp / "gated"), str(self.module), "3", "0", "-"],
                              env=dict(os.environ, FAIL_RANDOM="1"), capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        ledger = self.check_ledger(proc, NAMES, 3)
        self.assertEqual(ledger["functions"][0]["successful"], 0)

    def test_mt_independent_target_and_counts(self):
        proc = subprocess.run([str(self.tmp / "mt"), str(self.module), "2", "1", "0"],
                              capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ledger = self.check_ledger(proc, [NAMES[0]])
        self.assertGreater(ledger["functions"][0]["successful"], 0)
        self.assertEqual(ledger["functions"][0]["attempts"], ledger["functions"][0]["successful"])

    def test_gated_offsets_counts_without_namespace_identity_claim(self):
        proc = subprocess.run([str(self.tmp / "gated"), str(self.module), "3", "0", "-"],
                              capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ledger = self.check_ledger(proc, NAMES, 3, identity_gate=False)
        self.assertEqual([r["successful"] for r in ledger["functions"]], [3] * 6)

    def test_gated_failed_counts_without_namespace_identity_claim(self):
        proc = subprocess.run([str(self.tmp / "gated"), str(self.module), "3", "0", "-"],
                              env=dict(os.environ, FAIL_RANDOM="1"), capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        ledger = self.check_ledger(proc, NAMES, 3, identity_gate=False)
        self.assertEqual(ledger["functions"][0]["successful"], 0)

    def test_mt_offsets_counts_without_namespace_identity_claim(self):
        proc = subprocess.run([str(self.tmp / "mt"), str(self.module), "2", "1", "0"],
                              capture_output=True, text=True, timeout=5)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ledger = self.check_ledger(proc, [NAMES[0]], identity_gate=False)
        self.assertGreater(ledger["functions"][0]["successful"], 0)
        self.assertEqual(ledger["functions"][0]["attempts"], ledger["functions"][0]["successful"])


CENSUS = ROOT / "scripts/system-cell-census.py"


class CensusTests(unittest.TestCase):
    """The system-cell census records fork-free /proc ancestry for the burst arm."""

    def test_census_is_fork_free_by_construction(self):
        text = CENSUS.read_text(encoding="utf-8")
        for banned in ("subprocess", "os.system", "os.spawn", "os.fork",
                       "os.exec", "os.posix_spawn", "popen(", "check_output"):
            self.assertNotIn(banned, text,
                             "the census poll loop must never fork inside a system capture")

    def test_system_census_settled_is_written_before_the_workload_stops(self):
        # The capture window closes when the observer settles, before
        # the harness tail (terminate sleeps) forks: past the observer
        # settle, every workload stop in gated() must land after the
        # settled write, and the census must bind the harness root the
        # oracle never joins. (Pre-capture failure exits stop the
        # workload with no window at all and stay out of scope.)
        text = SHELL.read_text(encoding="utf-8")
        start = text.index("gated() {")
        following = text.index("counter_build_supported() {", start)
        gated = text[start:following]
        settled_region = gated[gated.index('then terminate "$pp"; observer_rc=$LAST_EXIT; fi'):]
        settled = '>> "$cell.census.settled"'
        self.assertEqual(settled_region.count(settled), 1,
                         "gated() must write the settled marker exactly once past the settle")
        mark = settled_region.index(settled)
        stops = []
        for needle in ('finish "$wl"', 'terminate "$wl"'):
            at = settled_region.find(needle)
            while at != -1:
                stops.append(at)
                at = settled_region.find(needle, at + 1)
        self.assertTrue(stops, "gated() must stop its workload")
        for stop in stops:
            self.assertLess(mark, stop,
                            "the settled marker must precede every workload stop")
        self.assertIn('"type": "harness"',
                      gated, "gated() must bind the harness root pid for the census")

    def test_census_records_births_exits_and_window_markers(self):
        children = 3
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            out, stop = tmp / "census.jsonl", tmp / "stop"
            capturing, settled, ready = tmp / "capturing", tmp / "settled", tmp / "ready"
            proc = subprocess.Popen(
                [sys.executable, "-I", str(CENSUS), "--out", str(out),
                 "--stop", str(stop), "--workload", str(os.getpid()),
                 "--capturing", str(capturing), "--settled", str(settled),
                 "--ready", str(ready),
                 "--poll-ms", "5"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            try:
                deadline = time.time() + 10
                while time.time() < deadline and not ready.exists():
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), "the census never finished its baseline: " +
                                (proc.stderr.read() if proc.poll() is not None else "still running"))
                capturing.touch()
                kids = [subprocess.Popen(
                    [sys.executable, "-I", "-c", "import time; time.sleep(30)"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    for _ in range(children)]
                try:
                    deadline = time.time() + 10
                    mine = []
                    while time.time() < deadline and len(mine) < children:
                        time.sleep(0.02)
                        try:
                            text = out.read_text(encoding="utf-8")
                        except OSError:
                            continue
                        mine = [json.loads(line) for line in text.splitlines()
                                if line.strip() and json.loads(line).get("type") == "birth"
                                and json.loads(line).get("ppid") == os.getpid()]
                    self.assertEqual(
                        len(mine), children,
                        "every spawned child is birth-recorded with its ppid "
                        "(census alive=%s, kids alive=%s)" % (
                            proc.poll() is None,
                            [kid.poll() is None for kid in kids]))
                    for kid in kids:
                        kid.terminate()
                    for kid in kids:
                        kid.wait(timeout=10)
                finally:
                    for kid in kids:
                        if kid.poll() is None:
                            kid.kill()
                            kid.wait(timeout=5)
                settled.touch()
                stop.touch()
                _, stderr = proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
            self.assertEqual(proc.returncode, 0, stderr)
            rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()
                    if line.strip()]
        kinds = [row["type"] for row in rows]
        self.assertEqual(kinds[0], "header")
        self.assertEqual(kinds[-1], "trailer")
        header = rows[0]
        self.assertEqual(header["schema"], "p11scope/system-cell-census/v1")
        self.assertEqual(header["workload_pid"], os.getpid())
        self.assertEqual(header["poll_ms"], 5)
        self.assertIs(type(header["census_start_mono_ns"]), int)
        baselines = [row for row in rows if row["type"] == "baseline"]
        self.assertTrue(any(row["pid"] == os.getpid() for row in baselines),
                        "the census baselines its live workload")
        births = [row for row in rows if row["type"] == "birth"]
        exits = [row for row in rows if row["type"] == "exit"]
        mine = [row for row in births if row["ppid"] == os.getpid()]
        self.assertGreaterEqual(len(mine), children,
                                "every spawned child is birth-recorded with its ppid")
        for row in mine:
            for key in ("pid", "ppid", "pgrp", "session", "flags", "starttime", "seen_mono_ns"):
                self.assertIs(type(row[key]), int, key)
            self.assertEqual(row["session"], os.getsid(os.getpid()))
            match = [exit for exit in exits
                     if exit["pid"] == row["pid"] and exit["starttime"] == row["starttime"]]
            self.assertEqual(len(match), 1, "each birth has exactly one matched exit")
            self.assertGreaterEqual(match[0]["exit_seen_mono_ns"], row["seen_mono_ns"])
        markers = [row for row in rows if row["type"] == "marker"]
        self.assertEqual([row["name"] for row in markers], ["capturing", "settled"])
        self.assertLessEqual(markers[0]["seen_mono_ns"], markers[1]["seen_mono_ns"])
        self.assertLessEqual(header["census_start_mono_ns"], markers[0]["seen_mono_ns"])
        self.assertLessEqual(markers[1]["seen_mono_ns"], rows[-1]["census_stop_mono_ns"])
        self.assertNotIn("comm", json.dumps(rows), "the census records ancestry, never names")
        self.assertNotIn("cmd", json.dumps(rows), "the census records ancestry, never command lines")

    def test_census_refuses_a_non_pid_workload(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            proc = subprocess.run(
                [sys.executable, "-I", str(CENSUS), "--out", str(tmp / "o"),
                 "--stop", str(tmp / "s"), "--workload", "0",
                 "--capturing", str(tmp / "c"), "--settled", str(tmp / "e"),
                 "--ready", str(tmp / "r")],
                capture_output=True, text=True, timeout=10)
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
