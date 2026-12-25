#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Rerunnable mutation sweep for the upgrade-cell artifact readers.

Each mutation is a small semantic deletion/weakening at one production guard
or validator site.  The harness copies only the upgrade-cell files into an
isolated temporary tree, applies exactly one textual mutation, and runs the
focused test named as that site's killer.  A mutation is killed when the test
returns non-zero; it survives when the focused test remains green.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_MODULE = ["python3", "-I", "tests/python/test_upgrade_cells.py"]
VALIDATOR_TEST = "UpgradeArtifactValidationTests"
GATE5_KILLER = "UpgradeGate5SimulationTests.test_simulated_negative_controls_fail_with_exact_typed_reasons"
GATE5_RPM_KILLER = "UpgradeGate5SimulationTests.test_simulated_rpm_uninstall_negatives_fail_with_exact_typed_reasons"
GATE6_KILLER = "UpgradeGate6ActivationTests.test_run_gate_activation_negative_controls"

GATE6_POSITIVE_KILLER = (
    "UpgradeGate6ActivationTests.test_run_gate_positive_synthetic_typed_flow_is_exact"
)
PROFILE_FLOW_KILLER = (
    "UpgradeGate6ActivationTests.test_profile_fixture_flow_requires_substantive_typed_conversion"
)
CBOM_SCHEMA_KILLER = f"{VALIDATOR_TEST}.test_cbom_inventory_validator_rejects_schema_violations"

MUTATIONS = [
    {
        "site": "b1 vocab removal computation",
        "file": "scripts/upgrade-gate6.py",
        "old": "                removed.add(f\"{prefix}.{label}\")",
        "new": "                pass",
        "killer": "UpgradeGate6PureTests.test_b1_vocab_removed_unexercised_fails",
    },
    {
        "site": "b1 vocab removed wiring",
        "file": "scripts/upgrade-gate6.py",
        "old": "        len(removed_labels) == 0,",
        "new": "        True,",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_b1_vocab_removed_fires",
    },
    {
        "site": "admission parity wiring",
        "file": "scripts/upgrade-gate6.py",
        "old": "    parity_ok, parity_detail, parity_extra = admission_parity(\n        old, new, old_ledger, new_ledger, post_stop=True)",
        "new": "    parity_ok, parity_detail, parity_extra = (True, \"\", {})",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_activation_negative_controls",
    },
    {
        "site": "measured post-stop call-site attestation",
        "file": "scripts/upgrade-gate6.py",
        "old": "        old, new, old_ledger, new_ledger, post_stop=True)",
        "new": "        old, new, old_ledger, new_ledger, post_stop=False)",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_admission_notes_recorded",
    },
    {
        "site": "admission notes wiring",
        "file": "scripts/upgrade-gate6.py",
        "old": "    result[\"notes\"][\"admission\"] = parity_extra",
        "new": "    pass",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_admission_notes_recorded",
    },
    {
        "site": "ledgers typed wiring",
        "file": "scripts/upgrade-gate6.py",
        "old": "        old_ledger_ok and new_ledger_ok,",
        "new": "        True,",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_activation_negative_controls",
    },
    {
        "site": "workload child digest loop",
        "file": "scripts/upgrade-softhsm-workload.py",
        "old": "    for _ in range(count):",
        "new": "    for _ in []:",
        "killer": "UpgradeWorkloadLoopTests.test_child_repeats_digest_during_lifetime",
    },
    {
        "site": "workload child digest pacing",
        "file": "scripts/upgrade-softhsm-workload.py",
        "old": """    for _ in range(count):
        digest_once(library)
        time.sleep(interval)""",
        "new": """    for _ in range(count):
        digest_once(library)
        pass""",
        "killer": "UpgradeWorkloadLoopTests.test_child_repeats_digest_during_lifetime",
    },
    {
        "site": "ledger missing refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if not ledger_dir.is_dir():",
        "new": "    if False:",
        "killer": "UpgradeGate6LedgerTests.test_ledger_missing_dir_refuses",
    },
    {
        "site": "ledger scale refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if child_count != workload.CHILD_COUNT:",
        "new": "    if False:",
        "killer": "UpgradeGate6LedgerTests.test_ledger_scale_refuses",
    },
    {
        "site": "ledger shortfall refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if crashed:\n        names = \" \".join(",
        "new": "    if False:\n        names = \" \".join(",
        "killer": "UpgradeGate6LedgerTests.test_ledger_shortfall_refuses_naming_crashed",
    },
    {
        "site": "ledger incomplete refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "        path = ledger_dir / f\"child-{index:02d}.json\"\n        if not path.is_file():",
        "new": "        path = ledger_dir / f\"child-{index:02d}.json\"\n        if False:",
        "killer": "UpgradeGate6LedgerTests.test_ledger_incomplete_child_file_refuses",
    },
    {
        "site": "ledger record typing",
        "file": "scripts/upgrade-gate6.py",
        "old": "        error = _ledger_record_error(path, record, index, crashed=False)\n        if error:",
        "new": "        error = _ledger_record_error(path, record, index, crashed=False)\n        if False:",
        "killer": "UpgradeGate6LedgerTests.test_ledger_record_untyped_refuses",
    },
    {
        "site": "ledger duplicate pid refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": """            return False, {}, f"{side} ledger {error}"
        if record["pid"] in seen_pids:
            return False, {}, f"{side} ledger duplicate pid {record['pid']}\"""",
        "new": """            return False, {}, f"{side} ledger {error}"
        pass""",
        "killer": "UpgradeGate6LedgerTests.test_ledger_duplicate_pid_refuses",
    },
    {
        "site": "ledger index set refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if set(children) | crashed_indexes != set(range(child_count)):",
        "new": "    if False:",
        "killer": "UpgradeGate6LedgerTests.test_ledger_shifted_index_set_refuses",
    },
    {
        "site": "admission tier row identity",
        "file": "scripts/upgrade-gate6.py",
        "old": "            return \"row\"",
        "new": "            return \"absent\"",
        "killer": "UpgradeGate6LedgerTests.test_admission_parity_ledgered_close_passes",
    },
    {
        "site": "admission tier folded identity",
        "file": "scripts/upgrade-gate6.py",
        "old": "                return \"folded\"",
        "new": "                return \"absent\"",
        "killer": "UpgradeGate6LedgerTests.test_admission_parity_ledgered_close_passes",
    },
    {
        "site": "admission tier gap identity",
        "file": "scripts/upgrade-gate6.py",
        "old": "            return \"gap\"",
        "new": "            return \"absent\"",
        "killer": "UpgradeGate6LedgerTests.test_admission_before_admission_gap_pair_passes",
    },
    {
        "site": "admission regression refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "        elif old_measured and not new_measured:",
        "new": "        elif False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_gap_losing_old_count_is_regression",
    },
    {
        "site": "admission new accounting refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if new_tier == \"absent\":",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_new_absent_old_unknown_fails_unaccounted",
    },
    {
        "site": "admission baseline note",
        "file": "scripts/upgrade-gate6.py",
        "old": "        elif not old_measured:",
        "new": "        elif False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_baseline_unmeasured_notes_not_failure",
    },
    {
        "site": "admission folded-unmeasured count",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if child_account_tier(document, child[\"pid\"]) == \"folded\"",
        "new": "        if child_account_tier(document, child[\"pid\"]) != \"folded\"",
        "killer": "UpgradeGate6LedgerTests.test_admission_folded_unmeasured_is_regression",
    },
    {
        "site": "admission vacuous entries note",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if not both:",
        "new": "    if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_vacuous_entries_passes_with_note",
    },
    {
        "site": "admission before-admission symmetry",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if old_before != new_before:",
        "new": "    if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_before_admission_sets_must_match",
    },
    {
        "site": "measured row observed gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if observation != OBSERVED_LABEL:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_row_usage_unknown_refuses",
    },
    {
        "site": "measured row count read",
        "file": "scripts/upgrade-gate6.py",
        "old": "        return True, count, None",
        "new": "        return True, 0, None",
        "killer": "UpgradeGate6LedgerTests.test_admission_count_dip_compensated_passes",
    },
    {
        "site": "measured row count gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if not _exact_int(count) or count < 1 or count >= EXACT_EDGE_CAP:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured row count bounds",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if not _exact_int(count) or count < 1 or count >= EXACT_EDGE_CAP:",
        "new": "        if not _exact_int(count) or count < 0 or count > EXACT_EDGE_CAP:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured post-stop gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if not post_stop:",
        "new": "    if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_non_post_stop_notes_not_compares",
    },
    {
        "site": "measured single edge cardinality",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if len(edges) != 1:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_multi_edge_is_unmeasured",
    },
    {
        "site": "measured row-id extraction",
        "file": "scripts/upgrade-gate6.py",
        "old": "                row_id = caller.get(\"id\")",
        "new": "                row_id = \"c0\"",
        "killer": "UpgradeGate6LedgerTests.test_source_linkage_resolves_each_pid_own_row",
    },
    {
        "site": "measured edge-caller match",
        "file": "scripts/upgrade-gate6.py",
        "old": "            if isinstance(item, dict) and item.get(\"caller\") == row_id",
        "new": "            if isinstance(item, dict)",
        "killer": "UpgradeGate6LedgerTests.test_source_linkage_resolves_each_pid_own_row",
    },
    {
        "site": "measured coverage state gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if state != \"counted\":",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_row_unknown_state_is_unmeasured",
    },
    {
        "site": "measured lossy gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if lossy is not False:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_row_lossy_is_unmeasured",
    },
    {
        "site": "measured saturated gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if saturated is not False:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_row_saturated_is_unmeasured",
    },
    {
        "site": "measured entries key set",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if set(entries) != EXACT_ENTRIES_KEYS:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured coverage key set",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if set(coverage) != EXACT_COVERAGE_KEYS:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured cap gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if cap != EXACT_EDGE_CAP:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured first-seen gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if not _exact_int(first_seen) or first_seen < 0:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured last-seen gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if not _exact_int(last_seen) or last_seen < 0:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured seen order gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if first_seen > last_seen:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured in-flight gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if in_flight is not False:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured since gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if not _exact_int(since_ns) or since_ns < 0:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured until gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if until_ns is not None and not (_exact_int(until_ns) and until_ns >= since_ns):",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured first-ns gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if first_ns is not None:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured missing-calls gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if missing is not None and not (_exact_int(missing) and missing > 0):",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "older build without the earlier-calls keys",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if not ADDED_COVERAGE_KEYS & set(coverage):",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured reason gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if reason is not None:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured detail gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if detail is not None:",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured entries shape",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if not isinstance(entries, dict):",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_admission_corrupt_entries_is_unmeasured",
    },
    {
        "site": "measured coverage shape",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if not isinstance(coverage, dict):",
        "new": "        if False:",
        "killer": "UpgradeGate6LedgerTests.test_exact_shape_table_from_live_edge",
    },
    {
        "site": "measured folded exclusion",
        "file": "scripts/upgrade-gate6.py",
        "old": """    if tier == "folded":
        return False, None, "tier:folded\"""",
        "new": """    if tier == "folded":
        return True, None, None""",
        "killer": "UpgradeGate6LedgerTests.test_admission_folded_unmeasured_is_regression",
    },
    {
        "site": "measured reasons recording",
        "file": "scripts/upgrade-gate6.py",
        "old": "            unmeasured_reasons[index] = {\n                \"old\": old_why, \"new\": new_why}",
        "new": "            pass",
        "killer": "UpgradeGate6LedgerTests.test_admission_unmeasured_reasons_name_first_key",
    },
    {
        "site": "measured reasons export",
        "file": "scripts/upgrade-gate6.py",
        "old": "        \"unmeasured_reasons\": unmeasured_reasons,",
        "new": "        \"unmeasured_reasons_typo\": unmeasured_reasons,",
        "killer": "UpgradeGate6LedgerTests.test_admission_unmeasured_reasons_name_first_key",
    },
    {
        "site": "admission entries shortfall refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if new_total < old_total:",
        "new": "    if False:",
        "killer": "UpgradeGate6PureTests.test_admission_parity_entries_shortfall_fails",
    },
    {
        "site": "workload ledger emission",
        "file": "scripts/upgrade-softhsm-workload.py",
        "old": "                record_reap(*entry)",
        "new": "                pass",
        "killer": "UpgradeWorkloadLoopTests.test_parent_emits_typed_ledger_for_all_children",
    },
    {
        "site": "workload ledger final record",
        "file": "scripts/upgrade-softhsm-workload.py",
        "old": "                \"completed\": len(completed),",
        "new": "                \"completed\": 0,",
        "killer": "UpgradeWorkloadLoopTests.test_parent_emits_typed_ledger_for_all_children",
    },
    {
        "site": "b1 schema undeclared refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if node072 is None:",
        "new": "    if False:",
        "killer": "UpgradeGate6PureTests.test_b1_schema_undeclared_key_fails",
    },
    {
        "site": "b1 schema declared-key allowance",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if schema071 is None:\n        return True, \"new in v0.7.2 schema\"",
        "new": "    if schema071 is None:\n        return False, \"new in v0.7.2 schema\"",
        "killer": "UpgradeGate6PureTests.test_b1_schema_declared_new_key_passes",
    },
    {
        "site": "b1 schema type-change refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if types071 != types072:",
        "new": "    if False:",
        "killer": "UpgradeGate6PureTests.test_b1_schema_type_change_fails",
    },
    {
        "site": "b1 schema nonempty type guard",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if not schema_effective_types(node072):",
        "new": "    if False:",
        "killer": "UpgradeGate6PureTests.test_b1_typeless_declaration_refuses",
    },
    {
        "site": "b1 schema enum type inference",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if isinstance(enum, list):",
        "new": "        if False:",
        "killer": "UpgradeGate6PureTests.test_b1_value_type_match_passes",
    },
    {
        "site": "b1 schema const type inference",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if \"const\" in current:",
        "new": "        if False:",
        "killer": "UpgradeGate6PureTests.test_b1_value_type_match_passes",
    },
    {
        "site": "b1 value type gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "            if not json_value_matches_type(value, want):",
        "new": "            if False:",
        "killer": "UpgradeGate6PureTests.test_b1_value_type_mismatch_fails",
    },
    {
        "site": "b1 values coverage guard",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if missing_values:",
        "new": "    if False:",
        "killer": "UpgradeGate6PureTests.test_b1_values_map_must_cover_consulted_paths",
    },
    {
        "site": "b1 values wiring",
        "file": "scripts/upgrade-gate6.py",
        "old": "    delta = evaluate_b1_delta(old_keys, new_keys, vocabularies,\n                              inventory_schema, None,\n                              new_values=new_values)",
        "new": "    delta = evaluate_b1_delta(old_keys, new_keys, vocabularies,\n                              inventory_schema, None)",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_positive_synthetic_typed_flow_is_exact",
    },
    {
        "site": "b1 value integer-number subsumption",
        "file": "scripts/upgrade-gate6.py",
        "old": "    return found == \"integer\" and \"number\" in want",
        "new": "    return False",
        "killer": "UpgradeGate6PureTests.test_b1_value_type_match_passes",
    },
    {
        "site": "b1 value bool-before-integer",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if isinstance(value, bool):\n        return \"boolean\"",
        "new": "    if isinstance(value, bool):\n        return \"integer\"",
        "killer": "UpgradeGate6PureTests.test_json_value_type_edges",
    },
    {
        "site": "b1 schema declared-type extraction",
        "file": "scripts/upgrade-gate6.py",
        "old": "        declared = current.get(\"type\")",
        "new": "        declared = None",
        "killer": "UpgradeGate6PureTests.test_b1_value_type_match_passes",
    },
    {
        "site": "b1 schemas success",
        "file": "scripts/upgrade-gate6.py",
        "old": "    check(\n        result,\n        \"b1_schemas\",\n        True,",
        "new": "    check(\n        result,\n        \"b1_schemas\",\n        False,",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_positive_synthetic_typed_flow_is_exact",
    },
    {
        "site": "inventory schema input binding",
        "file": "scripts/upgrade-gate6.py",
        "old": "    artifact_validation.set_inventory_schema_input(args.new_inventory_schema)",
        "new": "    pass",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_positive_synthetic_typed_flow_is_exact",
    },
    {
        "site": "inventory schema input refusal",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "        return [\"inventory schema input not configured: pass --new-inventory-schema\"]",
        "new": "        return []",
        "killer": "UpgradeArtifactValidationTests.test_inventory_errors_refuses_when_unconfigured",
    },
    {
        "site": "b2 schema dir wiring",
        "file": "scripts/upgrade-gate6.py",
        "old": "        old_schemas, new_schemas = load_object_observation_schemas(\n            args.old_schema_dir, args.new_schema_dir\n        )",
        "new": "        old_schemas, new_schemas = load_object_observation_schemas(\n            args.new_schema_dir, args.old_schema_dir\n        )",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_reads_schema_dirs_unmocked",
    },
    {
        "site": "b3 schema dir wiring",
        "file": "scripts/upgrade-gate6.py",
        "old": "        old_prof, new_prof = load_profile_schemas(\n            args.old_schema_dir, args.new_schema_dir\n        )",
        "new": "        old_prof, new_prof = load_profile_schemas(\n            args.new_schema_dir, args.old_schema_dir\n        )",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_reads_schema_dirs_unmocked",
    },
    {
        "site": "schema inputs digest record",
        "file": "scripts/upgrade-gate6.py",
        "old": "            \"sha256\": _digest(args.new_inventory_schema),",
        "new": "            \"sha256\": \"0\",",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_reads_schema_dirs_unmocked",
    },
    {
        "site": "b1 removed-vocab membership check",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if label in new_vocab.get(prefix, ()):",
        "new": "        if True:",
        "killer": "UpgradeGate6PureTests.test_b1_removed_reason_fails",
    },
    {
        "site": "b1 removed schema gate",
        "file": "scripts/upgrade-gate6.py",
        "old": "    for path in sorted(old_struct - new_struct):\n        allowed, _ = schema_allows_new_key(path, schema072, None)\n        if not allowed:\n            removed.add(path)",
        "new": "    for path in sorted(old_struct - new_struct):\n        allowed, _ = schema_allows_new_key(path, schema072, None)\n        if False:\n            removed.add(path)",
        "killer": "UpgradeGate6PureTests.test_b1_removed_when_schema_withdraws_path",
    },
    {
        "site": "usage totals attributed term",
        "file": "scripts/upgrade-gate6.py",
        "old": "            attributed += _usage_count(entries.get(\"count\"))",
        "new": "            attributed += 0",
        "killer": "UpgradeGate6PureTests.test_report_usage_totals_accounts_each_facet",
    },
    {
        "site": "usage totals departed term",
        "file": "scripts/upgrade-gate6.py",
        "old": "                departed += _usage_count(entries.get(\"count\"))",
        "new": "                departed += 0",
        "killer": "UpgradeGate6PureTests.test_report_usage_totals_accounts_each_facet",
    },
    {
        "site": "usage totals unbound term",
        "file": "scripts/upgrade-gate6.py",
        "old": "            unbound += _usage_count(unbound_section.get(\"entries\"))",
        "new": "            unbound += 0",
        "killer": "UpgradeGate6PureTests.test_report_usage_totals_accounts_each_facet",
    },
    {
        "site": "usage totals shortfall refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "        new_totals[\"total\"] >= old_totals[\"total\"],",
        "new": "        True,",
        "killer": "UpgradeGate6ActivationTests.test_usage_totals_shortfall_fails_by_name",
    },
    {
        "site": "gate6 usage totals check",
        "file": "scripts/upgrade-gate6.py",
        "old": "        \"usage_totals\",",
        "new": "        \"usage_totals_dropped\",",
        "killer": "UpgradeGate6ActivationTests.test_run_gate_positive_synthetic_typed_flow_is_exact",
    },
    {
        "site": "b1 unexpected-vocab membership check",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if label not in new_vocab.get(prefix, ()):",
        "new": "        if False:",
        "killer": "UpgradeGate6PureTests.test_b1_unexpected_reason_fails",
    },
    {
        "site": "b1 dynamic-leaf exemption",
        "file": "scripts/upgrade-gate6.py",
        "old": "                kind = \"dynamic\"",
        "new": "                kind = None",
        "killer": "UpgradeGate6PureTests.test_b1_dynamic_mapping_leaves_are_not_compared",
    },
    {
        "site": "b1 reason-node exemption",
        "file": "scripts/upgrade-gate6.py",
        "old": "                    kind = \"node\"",
        "new": "                    kind = None",
        "killer": "UpgradeGate6PureTests.test_b1_reason_node_absence_passes",
    },
    {
        "site": "b1 vocab loader unreadable refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "        return None, f\"refused: reason vocabularies unreadable: {exc}\"",
        "new": "        return {\"v071\": {}, \"v072\": {}}, \"\"",
        "killer": "UpgradeGate6PureTests.test_b1_vocabularies_loader_refuses",
    },
    {
        "site": "b1 vocab loader non-object refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "        return None, \"refused: reason vocabularies root is not an object\"",
        "new": "        return {\"v071\": {}, \"v072\": {}}, \"\"",
        "killer": "UpgradeGate6PureTests.test_b1_vocabularies_loader_refuses",
    },
    {
        "site": "b1 vocab loader map-set refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": "        if not isinstance(vocab, dict) or set(vocab) != expected:",
        "new": "        if False:",
        "killer": "UpgradeGate6PureTests.test_b1_vocabularies_loader_refuses",
    },
    {
        "site": "b1 vocab loader string-list refusal",
        "file": "scripts/upgrade-gate6.py",
        "old": """            if not isinstance(labels, list) or not all(
                isinstance(label, str) for label in labels
            ):""",
        "new": "            if False:",
        "killer": "UpgradeGate6PureTests.test_b1_vocabularies_loader_refuses",
    },
    {
        "site": "inventory schema launched_by_gap null branch",
        "file": "docs/schema/inventory-v1.schema.json",
        "old": """              {
                "type": "null"
              }
            ]
          },
          "launched_by_origin": {""",
        "new": """              {
                "type": "object",
                "required": ["zzz_no_such_key"]
              }
            ]
          },
          "launched_by_origin": {""",
        "killer": "UpgradeArtifactValidationTests.test_inventory_accepts_producer_grounded_nulls_and_conditionals",
    },
    {
        "site": "inventory schema unobserved late_discovery reason",
        "file": "docs/schema/inventory-v1.schema.json",
        "old": """                    "late_discovery",
""",
        "new": "",
        "killer": "UpgradeArtifactValidationTests.test_inventory_accepts_producer_grounded_nulls_and_conditionals",
    },
    {
        "site": "inventory schema ancestor folded key",
        "file": "docs/schema/inventory-v1.schema.json",
        "old": """                "exe_gap": {
                  "type": "string"
                },
                "folded": {
                  "type": "integer",
                  "minimum": 1
                }""",
        "new": """                "exe_gap": {
                  "type": "string"
                }""",
        "killer": "UpgradeArtifactValidationTests.test_inventory_accepts_producer_grounded_nulls_and_conditionals",
    },
    {
        "site": "jsonschema required keyword",
        "file": "scripts/json_schema.py",
        "old": "        required = schema.get(\"required\", [])",
        "new": "        required = []",
        "killer": "UpgradeJsonSchemaConformanceTests.test_conformance_matrix",
    },
    {
        "site": "jsonschema strict additional default",
        "file": "scripts/json_schema.py",
        "old": "            \"additionalProperties\", False if (self.strict and declares) else True",
        "new": "            \"additionalProperties\", True",
        "killer": "UpgradeJsonSchemaConformanceTests.test_conformance_matrix",
    },
    {
        "site": "jsonschema const comparison",
        "file": "scripts/json_schema.py",
        "old": "            if instance != value or type(instance) is not type(value):",
        "new": "            if False:",
        "killer": "UpgradeJsonSchemaConformanceTests.test_conformance_matrix",
    },
    {
        "site": "jsonschema integer bool exclusion",
        "file": "scripts/json_schema.py",
        "old": "        return isinstance(instance, int) and not isinstance(instance, bool)",
        "new": "        return isinstance(instance, int)",
        "killer": "UpgradeJsonSchemaConformanceTests.test_conformance_matrix",
    },
    {
        "site": "diff positive compared-field swapped for occurrences",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": """    compared = summary.get("application_groups_compared") if isinstance(summary, dict) else None""",
        "new": """    _swapped = _snapshot_evidence(document, "before") or {}
    compared = len(_swapped.get("caller_occurrences") or [])""",
        "killer": "UpgradeArtifactValidationTests.test_diff_compared_group_positive_rule",
    },
    {
        "site": "diff positive compared-count clause",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": """    if not is_int(compared) or compared < 1:
        errors.append("diff positive payload: fewer than one compared application group")""",
        "new": "    pass",
        "killer": "UpgradeArtifactValidationTests.test_diff_compared_group_positive_rule",
    },
    {
        "site": "diff positive backed-rows clause",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": """    if not backed:
        errors.append("diff positive payload: no compared group backed by rows on both sides")""",
        "new": "    pass",
        "killer": "UpgradeArtifactValidationTests.test_diff_compared_group_positive_rule",
    },
    {
        "site": "diff reference bounds check call",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "        errors.extend(diff_reference_errors(document))",
        "new": "        pass",
        "killer": "UpgradeArtifactValidationTests.test_diff_references_must_resolve_inside_pools",
    },
    {
        "site": "diff ordering check call",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "        errors.extend(diff_ordering_errors(document))",
        "new": "        pass",
        "killer": "UpgradeArtifactValidationTests.test_diff_ordering_must_hold",
    },
    {
        "site": "diff occurrence cardinality check",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": """    evidence = snapshot.get("evidence") if isinstance(snapshot.get("evidence"), dict) else {}
    for pool, kind in (("caller_occurrences", "callers"),
                       ("module_occurrences", "modules"),
                       ("edge_occurrences", "edges")):""",
        "new": "    evidence = {}\n    for pool, kind in ():",
        "killer": "UpgradeArtifactValidationTests.test_diff_occurrence_cardinality_matches_sources",
    },
    {
        "site": "inventory object-observations dispatch call",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "        errors.extend(object_observations_schema_errors(document.get(\"object_observations\")))",
        "new": "        pass",
        "killer": "UpgradeArtifactValidationTests.test_inventory_strict_mode_rejects_mistyped_nested_contract_fields",
    },
    {
        "site": "inventory object-observations version guard",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    if not is_int(version) or version not in OBJECT_OBSERVATION_SCHEMA_FILES:",
        "new": "    if False:",
        "killer": "UpgradeArtifactValidationTests.test_object_observations_dispatch_refuses_unknown_version",
    },
    {
        "site": "cbom inventory format-version gate",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": """    format_errors = cbom_format_errors(document)
    if format_errors:
        return format_errors
    source_errors = inventory_errors(source)""",
        "new": "    source_errors = inventory_errors(source)",
        "killer": "UpgradeArtifactValidationTests.test_cbom_exact_format_and_version_refusals",
    },
    {
        "site": "cbom profile format-version gate",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": """    format_errors = cbom_format_errors(document)
    if format_errors:
        return format_errors
    if not isinstance(profile, dict):""",
        "new": "    if not isinstance(profile, dict):",
        "killer": "UpgradeGate6ActivationTests.test_profile_fixture_flow_requires_substantive_typed_conversion",
    },
    {
        "site": "gate6 old-binary pin call",
        "file": "scripts/upgrade-gate6.py",
        "old": '        verify_artifact_pin("v071-observer-binary", args.old_binary),',
        "new": "",
        "killer": "UpgradeGate6ActivationTests.test_inputs_present_refuses_unpinned_binary",
    },
    {
        "site": "gate6 fixture pin call",
        "file": "scripts/upgrade-gate6.py",
        "old": '        verify_artifact_pin("v071-profile-fixture", PROFILE_FIXTURE),',
        "new": "",
        "killer": "UpgradeGate6ActivationTests.test_inputs_present_refuses_tampered_fixture",
    },
    {
        "site": "gate6 pin comparison",
        "file": "scripts/upgrade-gate6.py",
        "old": "    if digest != want:",
        "new": "    if digest == want:",
        "killer": "UpgradeGate6ActivationTests.test_verify_artifact_pin_match_mismatch_missing",
    },
    {
        "site": "gate5 old-package pin call",
        "file": "scripts/upgrade-gate5.sh",
        "old": "  verify_old_package_pin",
        "new": "  :",
        "killer": "UpgradeGate5SimulationTests.test_simulated_negative_controls_fail_with_exact_typed_reasons",
    },
    {
        "site": "gate5 owned-path normalization",
        "file": "scripts/upgrade-gate5.sh",
        "old": """    case "$path" in
      */.) path="${path%/.}"; [ -n "$path" ] || path="/";;
    esac""",
        "new": "    :",
        "killer": "UpgradeGate5SimulationTests.test_simulated_negative_controls_fail_with_exact_typed_reasons",
    },
    {
        "site": "gate5 wart pin upstream entry",
        "file": "scripts/upgrade-gate5.sh",
        "old": " /usr/share/doc/p11scope/notices/licenses/upstream\"",
        "new": "\"",
        "killer": "UpgradeGate5SimulationTests.test_simulated_rpm_uninstall_negatives_fail_with_exact_typed_reasons",
    },
    {
        "site": "gate5 old capture typed validation",
        "file": "scripts/upgrade-gate5.sh",
        "old": '  validation_detail="$(validate_inventory_report "$WORKDIR/pre-upgrade.json")" || fail "old capture report failed typed validation: $validation_detail"',
        "new": '  validation_detail="typed validation disabled"',
        "killer": GATE5_KILLER,
    },
    {
        "site": "gate5 new capture typed validation",
        "file": "scripts/upgrade-gate5.sh",
        "old": '  validation_detail="$(validate_inventory_report "$WORKDIR/post-upgrade.json")" || fail "new capture report failed typed validation: $validation_detail"',
        "new": '  validation_detail="typed validation disabled"',
        "killer": GATE5_KILLER,
    },
    {
        "site": "gate5 leftover pin comparison",
        "file": "scripts/upgrade-gate5.sh",
        "old": '  [ "$leftovers" = "$wanted" ] || fail "$phase uninstall leftovers differ: got [$leftovers] want [$wanted]"',
        "new": '  :',
        "killer": GATE5_RPM_KILLER,
    },
    {
        "site": "gate5 leftover stray scan",
        "file": "scripts/upgrade-gate5.sh",
        "old": "    stray=\"$(printf '%s' \"$stray_out\" | head -20)\"",
        "new": '    stray=""',
        "killer": GATE5_KILLER,
    },
    {
        "site": "gate5 old uninstall observation call",
        "file": "scripts/upgrade-gate5.sh",
        "old": '  observe_uninstall_leftovers old',
        "new": '  :',
        "killer": GATE5_KILLER,
    },
    {
        "site": "gate5 new uninstall observation call",
        "file": "scripts/upgrade-gate5.sh",
        "old": '  observe_uninstall_leftovers new',
        "new": '  :',
        "killer": GATE5_KILLER,
    },
    {
        "site": "gate5 binary-survived uninstall check",
        "file": "scripts/upgrade-gate5.sh",
        "old": '  [ -e "$P11SCOPE_BIN" ] && fail "installed binary survived $phase uninstall"',
        "new": '  :',
        "killer": GATE5_KILLER,
    },
    {
        "site": "gate6 inventory_reports_typed verdict",
        "file": "scripts/upgrade-gate6.py",
        "old": "        not inventory_errors,",
        "new": "        True,",
        "killer": GATE6_KILLER,
    },
    {
        "site": "gate6 cbom_old_typed flow validation",
        "file": "scripts/upgrade-gate6.py",
        "old": "        cbom_errors = artifact_validation.cbom_inventory_errors(cbom, old)",
        "new": "        cbom_errors = []",
        "killer": GATE6_KILLER,
    },
    {
        "site": "gate6 diff_old_old_zero typed validation",
        "file": "scripts/upgrade-gate6.py",
        "old": "            zero_errors = artifact_validation.diff_errors(same_diff, old, old)",
        "new": "            zero_errors = []",
        "killer": GATE6_KILLER,
    },
    {
        "site": "gate6 diff_typed validation",
        "file": "scripts/upgrade-gate6.py",
        "old": "        diff_errors = artifact_validation.diff_errors(diff_doc, old, new)",
        "new": "        diff_errors = []",
        "killer": GATE6_KILLER,
    },
    {
        "site": "gate6 b2 injected cbom typed validation",
        "file": "scripts/upgrade-gate6.py",
        "old": "            cbom_errors = artifact_validation.cbom_inventory_errors(cbom, injected)",
        "new": "            cbom_errors = []",
        "killer": GATE6_KILLER,
    },
    {
        "site": "gate6 b3 profile cbom typed validation",
        "file": "scripts/upgrade-gate6.py",
        "old": "            profile_errors = artifact_validation.cbom_profile_errors(cbom, profile_doc)",
        "new": "            profile_errors = []",
        "killer": GATE6_KILLER,
    },
    {
        "site": "gate6 b3 old-against-tag schema check",
        "file": "scripts/upgrade-gate6.py",
        "old": '        "b3_old_schema_passes",',
        "new": '        "b3_old_schema_passes_dropped",',
        "killer": GATE6_POSITIVE_KILLER,
    },
    {
        "site": "gate6 b3 old-against-head expected-failure check",
        "file": "scripts/upgrade-gate6.py",
        "old": '        "b3_old_against_head_expected_failure",',
        "new": '        "b3_old_against_head_expected_failure_dropped",',
        "killer": GATE6_POSITIVE_KILLER,
    },
    {
        "site": "gate6 diff churn lifecycle check",
        "file": "scripts/upgrade-gate6.py",
        "old": '        "diff_churn_lifecycle",',
        "new": '        "diff_churn_lifecycle_dropped",',
        "killer": GATE6_POSITIVE_KILLER,
    },
    {
        "site": "b3 then coupling assertion",
        "file": "scripts/upgrade-gate6.py",
        "old": "    coupling_ok = coupling == expected_coupling",
        "new": "    coupling_ok = True",
        "killer": "UpgradeGate6ActivationTests.test_b3_coupling_dropped_fails",
    },
    {
        "site": "b3 exact delta assertion",
        "file": "scripts/upgrade-gate6.py",
        "old": "        not added and not removed,",
        "new": "        True,",
        "killer": "UpgradeGate6ActivationTests.test_b3_full_required_again_fails",
    },
    {
        "site": "b3 coupling enforcement",
        "file": "scripts/upgrade-gate6.py",
        "old": "        not full_errors and not unenforced,",
        "new": "        True,",
        "killer": "UpgradeGate6ActivationTests.test_b3_coupling_never_fires_fails",
    },
    {
        "site": "b3 inverse old-validates",
        "file": "scripts/upgrade-gate6.py",
        "old": "        not head_schema_errors,",
        "new": "        True,",
        "killer": "UpgradeGate6ActivationTests.test_b3_inverse_rejects_old",
    },
    {
        "site": "gate6 b3 coupling enforced check",
        "file": "scripts/upgrade-gate6.py",
        "old": '        "b3_coupling_enforced",',
        "new": '        "b3_coupling_enforced_dropped",',
        "killer": GATE6_POSITIVE_KILLER,
    },
    {
        "site": "lifecycle fold names extraction",
        "file": "scripts/upgrade-gate6.py",
        "old": "        accepted_folds = fold_limitation_names(\n            json.loads(Path(args.new_diff_schema).read_text())\n        )",
        "new": "        accepted_folds = set()",
        "killer": "UpgradeGate6ActivationTests.test_lifecycle_accepts_sided_name_from_schema",
    },
    {
        "site": "diff schema input binding",
        "file": "scripts/upgrade-gate6.py",
        "old": "    artifact_validation.set_diff_schema_input(args.new_diff_schema)",
        "new": "    pass",
        "killer": GATE6_POSITIVE_KILLER,
    },
    {
        "site": "diff schema input refusal",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "        return [\"diff schema input not configured: pass --new-diff-schema\"]",
        "new": "        return []",
        "killer": f"{VALIDATOR_TEST}.test_diff_errors_refuses_when_unconfigured",
    },
    {
        "site": "cbom exact source flow-through comparison",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    for name, wanted in expected.items():",
        "new": "    for name, wanted in {}.items():",
        "killer": GATE6_KILLER,
    },
    {
        "site": "cbom numeric property decimal loop",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    for name in CBOM_NUMERIC_PROPERTIES:",
        "new": "    for name in ():",
        "killer": f"{VALIDATOR_TEST}.test_cbom_inventory_validator_requires_source_flow_through",
    },
    {
        "site": "profile providers derivation",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '        "p11scope:providers": str(len(modules)),',
        "new": '        "p11scope:providers": "0",',
        "killer": PROFILE_FLOW_KILLER,
    },
    {
        "site": "profile algorithms derivation",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '        "p11scope:algorithms": str(len(mechanism_ids)),',
        "new": '        "p11scope:algorithms": "0",',
        "killer": PROFILE_FLOW_KILLER,
    },
    {
        "site": "inventory positive caller row",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    if len(document.get("callers", [])) < 1:',
        "new": "    if False:",
        "killer": f"{VALIDATOR_TEST}.test_inventory_positive_payload_rejects_hollow_typed_rows",
    },
    {
        "site": "inventory positive provider row",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    if len(document.get("modules", [])) < 1:',
        "new": "    if False:",
        "killer": f"{VALIDATOR_TEST}.test_inventory_positive_payload_rejects_hollow_typed_rows",
    },
    {
        "site": "inventory positive caller-provider edge",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    if len(document.get("edges", [])) < 1:',
        "new": "    if False:",
        "killer": f"{VALIDATOR_TEST}.test_inventory_positive_payload_rejects_hollow_typed_rows",
    },
    {
        "site": "cbom positive applications count equality",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    for name in ("applications", "providers", "algorithms", "keys"):',
        "new": '    for name in ("providers", "algorithms", "keys"):',
        "killer": f"{VALIDATOR_TEST}.test_cbom_inventory_validator_requires_source_flow_through",
    },
    {
        "site": "cbom positive providers count equality",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    for name in ("applications", "providers", "algorithms", "keys"):',
        "new": '    for name in ("applications", "algorithms", "keys"):',
        "killer": f"{VALIDATOR_TEST}.test_cbom_inventory_validator_requires_source_flow_through",
    },
    {
        "site": "cbom positive algorithms count equality",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    for name in ("applications", "providers", "algorithms", "keys"):',
        "new": '    for name in ("applications", "providers", "keys"):',
        "killer": f"{VALIDATOR_TEST}.test_cbom_inventory_validator_requires_source_flow_through",
    },
    {
        "site": "cbom positive keys count equality",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    for name in ("applications", "providers", "algorithms", "keys"):',
        "new": '    for name in ("applications", "providers", "algorithms"):',
        "killer": f"{VALIDATOR_TEST}.test_cbom_inventory_validator_requires_source_flow_through",
    },
    {
        "site": "cbom positive inventory applications minimum",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    minimums = ("providers", "algorithms") if profile_input else ("applications", "providers", "algorithms")',
        "new": '    minimums = ("providers", "algorithms") if profile_input else ("providers", "algorithms")',
        "killer": f"{VALIDATOR_TEST}.test_cbom_inventory_validator_requires_source_flow_through",
    },
    {
        "site": "cbom positive inventory providers minimum",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    minimums = ("providers", "algorithms") if profile_input else ("applications", "providers", "algorithms")',
        "new": '    minimums = ("providers", "algorithms") if profile_input else ("applications", "algorithms")',
        "killer": f"{VALIDATOR_TEST}.test_cbom_inventory_validator_requires_source_flow_through",
    },
    {
        "site": "cbom positive inventory algorithms minimum",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    minimums = ("providers", "algorithms") if profile_input else ("applications", "providers", "algorithms")',
        "new": '    minimums = ("providers", "algorithms") if profile_input else ("applications", "providers")',
        "killer": f"{VALIDATOR_TEST}.test_cbom_inventory_validator_requires_source_flow_through",
    },
    {
        "site": "cbom positive profile providers minimum",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    minimums = ("providers", "algorithms") if profile_input else ("applications", "providers", "algorithms")',
        "new": '    minimums = ("algorithms",) if profile_input else ("applications", "providers", "algorithms")',
        "killer": PROFILE_FLOW_KILLER,
    },
    {
        "site": "cbom positive profile algorithms minimum",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": '    minimums = ("providers", "algorithms") if profile_input else ("applications", "providers", "algorithms")',
        "new": '    minimums = ("providers",) if profile_input else ("applications", "providers", "algorithms")',
        "killer": PROFILE_FLOW_KILLER,
    },
    {
        "site": "diff positive before caller occurrence",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": """    for side in ("before", "after"):
        evidence = _snapshot_evidence(document, side)
        occurrences = evidence.get("caller_occurrences") if evidence is not None else None""",
        "new": """    for side in ("after",):
        evidence = _snapshot_evidence(document, side)
        occurrences = evidence.get("caller_occurrences") if evidence is not None else None""",
        "killer": f"{VALIDATOR_TEST}.test_diff_positive_payload_rejects_hollow_caller_projections",
    },
    {
        "site": "diff positive after caller occurrence",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": """    for side in ("before", "after"):
        evidence = _snapshot_evidence(document, side)
        occurrences = evidence.get("caller_occurrences") if evidence is not None else None""",
        "new": """    for side in ("before",):
        evidence = _snapshot_evidence(document, side)
        occurrences = evidence.get("caller_occurrences") if evidence is not None else None""",
        "killer": f"{VALIDATOR_TEST}.test_diff_positive_payload_rejects_hollow_caller_projections",
    },
    {
        "site": "inventory product-schema shape call",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    errors = product_schema_errors(document, _INVENTORY_SCHEMA_INPUT, \"inventory\")",
        "new": "    errors = []",
        "killer": f"{VALIDATOR_TEST}.test_inventory_validator_rejects_each_required_root_field",
    },
    {
        "site": "cbom inventory product-schema shape call",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "        errors.append(\"cbom property 'p11scope:gaps_suppressed' is present for a zero source count\")\n    if not errors:\n        errors.extend(product_schema_errors(document, CBOM_SCHEMA_FILE, \"cbom\"))",
        "new": "        errors.append(\"cbom property 'p11scope:gaps_suppressed' is present for a zero source count\")\n    if False:\n        errors.extend(product_schema_errors(document, CBOM_SCHEMA_FILE, \"cbom\"))",
        "killer": CBOM_SCHEMA_KILLER,
    },
    {
        "site": "cbom profile product-schema shape call",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    props = compare_cbom_properties(document, expected, errors)\n    if scope is None and \"p11scope:scope\" in props:\n        errors.append(\"cbom property 'p11scope:scope' is present for a scope-free source\")\n    if not errors:\n        errors.extend(product_schema_errors(document, CBOM_SCHEMA_FILE, \"cbom\"))",
        "new": "    props = compare_cbom_properties(document, expected, errors)\n    if scope is None and \"p11scope:scope\" in props:\n        errors.append(\"cbom property 'p11scope:scope' is present for a scope-free source\")\n    if False:\n        errors.extend(product_schema_errors(document, CBOM_SCHEMA_FILE, \"cbom\"))",
        "killer": PROFILE_FLOW_KILLER,
    },
    {
        "site": "cbom profile scope schema gate",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    if profile.get(\"schema\") != PROFILE_SCHEMA:",
        "new": "    if False:",
        "killer": "UpgradeGate6ActivationTests.test_profile_cbom_v2_scope_stays_undeclared",
    },
    {
        "site": "cbom profile scope enum filter",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    return scope if scope in PROFILE_SCOPE_ENUM else None",
        "new": "    return scope",
        "killer": "UpgradeGate6ActivationTests.test_profile_cbom_non_enum_scope_stays_undeclared",
    },
    {
        "site": "cbom profile scope expectation",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    if scope is not None:\n        expected[\"p11scope:scope\"] = scope",
        "new": "    if False:\n        expected[\"p11scope:scope\"] = scope",
        "killer": "UpgradeGate6ActivationTests.test_profile_cbom_scope_matches_the_declared_enum",
    },
    {
        "site": "cbom profile scope absence check",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    if scope is None and \"p11scope:scope\" in props:",
        "new": "    if False:",
        "killer": "UpgradeGate6ActivationTests.test_profile_cbom_without_source_scope_rejects_an_invented_one",
    },
    {
        "site": "diff product-schema shape call",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    diff_source_consistency(document.get(\"after\"), after_source, \"after\", errors)\n    if not errors:\n        errors.extend(product_schema_errors(document, _DIFF_SCHEMA_INPUT, \"diff\"))",
        "new": "    diff_source_consistency(document.get(\"after\"), after_source, \"after\", errors)\n    if False:\n        errors.extend(product_schema_errors(document, _DIFF_SCHEMA_INPUT, \"diff\"))",
        "killer": f"{VALIDATOR_TEST}.test_diff_validator_requires_ten_field_typed_document_and_consistency",
    },
    {
        "site": "diff snapshot/source exact consistency",
        "file": "scripts/upgrade_artifact_validation.py",
        "old": "    if source is None or not isinstance(snapshot, dict) or not isinstance(source, dict):\n        return",
        "new": "    return",
        "killer": f"{VALIDATOR_TEST}.test_diff_validator_rejects_snapshot_inconsistent_with_source",
    },
]

CONTROL_TESTS = [
    VALIDATOR_TEST,
    "UpgradeGate5SimulationTests",
    "UpgradeGate6ActivationTests",
    "UpgradeGate6PureTests",
    "UpgradeGate6LedgerTests",
    "UpgradeJsonSchemaConformanceTests",
    "UpgradeWorkloadLoopTests",
]


def control_tests_ran(output: str) -> int:
    """Parse the unittest "Ran N tests" count; 0 when absent (a zero-match
    selector or crashed runner must never count as a green control)."""
    match = re.search(r"^Ran (\d+) tests", output or "", re.MULTILINE)
    return int(match.group(1)) if match else 0


def copy_cell_tree(destination: Path) -> None:
    for relative in (
        "scripts/upgrade-gate5.sh",
        "scripts/upgrade-gate6.py",
        "scripts/upgrade_artifact_validation.py",
        "scripts/upgrade-artifact-pins.json",
        "scripts/upgrade-reason-vocabularies.json",
        "scripts/json_schema.py",
        "scripts/upgrade-softhsm-workload.py",
        "tests/python/test_upgrade_cells.py",
        "tests/fixtures/upgrade/v071-observed-profile.json",
        "tests/fixtures/upgrade/v071-inventory-native.json",
        "tests/fixtures/upgrade/valid-inventory.json",
        "tests/fixtures/upgrade/live-exact-entries.json",
        "Cargo.toml",
    ):
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    shutil.copytree(ROOT / "docs/schema", destination / "docs/schema")


class MutationTableError(ValueError):
    """The mutation table names a stale site (absent/ambiguous needle or
    dangling killer). Carries EVERY bad row in `bad_rows`, never just the
    first failure."""

    def __init__(self, bad_rows: list[dict]):
        self.bad_rows = bad_rows
        lines = [f"stale mutation table: {len(bad_rows)} bad row(s)"]
        for row in bad_rows:
            lines.append(f"  {row['file']}: {row['site']}: {'; '.join(row['problems'])}")
        super().__init__("\n".join(lines))


def validate_mutations(mutations: list[dict], root: Path = ROOT) -> list[dict]:
    """Self-check every row against the committed tree: each needle must
    occur exactly once in its target file and each named killer test must
    exist. Returns per-row {"site", "file", "line"} in order. Raises
    MutationTableError listing EVERY bad row."""
    texts: dict[str, str] = {}
    for mutation in mutations:
        relative = mutation["file"]
        if relative not in texts:
            texts[relative] = (root / relative).read_text(encoding="utf-8")
    test_tree = ast.parse(
        (root / "tests/python/test_upgrade_cells.py").read_text(encoding="utf-8")
    )
    methods_by_class: dict[str, set[str]] = {}
    for node in test_tree.body:
        if isinstance(node, ast.ClassDef):
            methods_by_class[node.name] = {
                item.name
                for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
    bad_rows = []
    checked = []
    for mutation in mutations:
        problems = []
        count = texts[mutation["file"]].count(mutation["old"])
        if count == 0:
            problems.append("needle absent from target file")
        elif count > 1:
            problems.append(
                f"needle occurs {count}x in target file (must be exactly once)"
            )
        killer = mutation["killer"]
        cls, _, method = killer.partition(".")
        if cls not in methods_by_class:
            problems.append(f"unknown killer class {cls!r}")
        elif method and method not in methods_by_class[cls]:
            problems.append(f"unknown killer test {killer!r}")
        if problems:
            bad_rows.append(
                {
                    "site": mutation["site"],
                    "file": mutation["file"],
                    "problems": problems,
                }
            )
        else:
            text = texts[mutation["file"]]
            line = text[: text.index(mutation["old"])].count("\n") + 1
            checked.append(
                {"site": mutation["site"], "file": mutation["file"], "line": line}
            )
    if bad_rows:
        raise MutationTableError(bad_rows)
    return checked


def mutation_line(path: Path, needle: str) -> int:
    text = path.read_text(encoding="utf-8")
    index = text.index(needle)
    return text[:index].count("\n") + 1


def apply_mutation(tree: Path, mutation: dict) -> None:
    path = tree / mutation["file"]
    text = path.read_text(encoding="utf-8")
    if mutation["old"] not in text:
        raise RuntimeError(f"mutation text absent for {mutation['site']}")
    path.write_text(text.replace(mutation["old"], mutation["new"], 1), encoding="utf-8")


def run_tests(tree: Path, selectors: list[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*TEST_MODULE, *selectors],
        cwd=tree,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        check=False,
    )


def sweep(mutations: list[dict], timeout: int, keep: bool) -> dict:
    validate_mutations(mutations)
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="upgrade-mutation-sweep-") as tmp:
        base = Path(tmp)
        control_tree = base / "control"
        control_tree.mkdir()
        copy_cell_tree(control_tree)
        control = run_tests(control_tree, CONTROL_TESTS, timeout)
        control_ran = control_tests_ran(control.stdout or "")
        if control_ran < 1:
            control.returncode = 1
        results = []
        for index, mutation in enumerate(mutations):
            tree = base / f"mutation-{index}"
            tree.mkdir()
            copy_cell_tree(tree)
            apply_mutation(tree, mutation)
            try:
                completed = run_tests(tree, [mutation["killer"]], timeout)
                output = completed.stdout[-3000:]
                returncode = completed.returncode
                error = ""
            except subprocess.TimeoutExpired as exc:
                output = (exc.stdout or "")[-3000:] if isinstance(exc.stdout, str) else ""
                returncode = None
                error = f"timeout after {timeout}s"
            original = ROOT / mutation["file"]
            line = mutation_line(original, mutation["old"])
            killed = returncode not in (0, None)
            results.append(
                {
                    "site": mutation["site"],
                    "file": mutation["file"],
                    "line": line,
                    "guard": mutation["old"].strip().replace("\n", " ")[:180],
                    "killer": mutation["killer"],
                    "returncode": returncode,
                    "killed": killed,
                    "error": error,
                    "output_tail": output,
                }
            )
            if not keep:
                shutil.rmtree(tree, ignore_errors=True)
    killed_count = sum(1 for row in results if row["killed"])
    return {
        "control": {
            "selectors": CONTROL_TESTS,
            "returncode": control.returncode,
            "tests_ran": control_ran,
            "output_tail": control.stdout[-3000:],
        },
        "mutations": results,
        "total": len(results),
        "killed": killed_count,
        "survived": len(results) - killed_count,
        "seconds": round(time.time() - started, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, help="write machine-readable sweep results")
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--keep", action="store_true", help="keep mutated copies inside the sweep tempdir while it exists")
    parser.add_argument("--list", action="store_true", help="validate and list mutation sites without running tests")
    args = parser.parse_args()
    try:
        checked = validate_mutations(MUTATIONS)
    except MutationTableError as exc:
        print(f"upgrade-mutation-sweep: {exc}", file=sys.stderr)
        return 2
    if args.list:
        killers = {row["site"]: row["killer"] for row in MUTATIONS}
        for row in checked:
            print(f"{row['file']}:{row['line']}: {row['site']} -> {killers[row['site']]}")
        return 0
    result = sweep(MUTATIONS, args.timeout, args.keep)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(f"mutation sweep: {result['killed']}/{result['total']} killed, control rc={result['control']['returncode']}")
    for row in result["mutations"]:
        state = "KILLED" if row["killed"] else "SURVIVED"
        print(f"{state} {row['file']}:{row['line']} {row['site']} ({row['killer']})")
    return 0 if result["control"]["returncode"] == 0 and result["survived"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
