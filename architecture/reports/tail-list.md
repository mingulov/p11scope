<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Tail list: files of 1,001 to 2,000 lines (v0.7.3 T1, report)

Base: v0.7.2 tag `01aff5baf` plus this lane's guardrails (no product
changes). Counts are `wc -l` at the tag, the same measurement as
`architecture/size-ratchet.toml`.

Method: the 73 in-scope files between 1,001 and 2,000 lines. Per plan
r1 section 3.2, each splits to the 1,000-line target, or carries an
exception row (two files below do: `build.rs` and
`crates/bpf-multi/src/lib.rs`, marked `*`).

| Lines | File |
|---|---|
| 1980 | `src/metrics/counter_collector.rs` |
| 1979 | `crates/discover/src/isolation.rs` |
| 1956 | `src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs` |
| 1882 | `src/discovery/overlay_witness.rs` |
| 1881 | `src/discovery/loader.rs` |
| 1822 | `src/process/leader_exit.rs` |
| 1821 | `src/scope.rs` |
| 1753 | `crates/manifest/src/elf.rs` |
| 1734 | `src/caller_metadata.rs` |
| 1719 | `src/inventory/diff/input.rs` |
| 1705 | `tests/discovery_scan.rs` |
| 1695 | `src/attach/inventory/capture/privileged_tests.rs` |
| 1689 | `src/semantic_capture/tests/custody_chain_tests/sem5_feed.rs` |
| 1679 | `src/memory_counters.rs` |
| 1635 | `src/semantics_objects.rs` |
| 1623 | `build.rs` * |
| 1594 | `src/semantics_objects/journal/ledger.rs` |
| 1591 | `src/inventory/promotion/state.rs` |
| 1586 | `src/discovery/inventory_count_eligibility.rs` |
| 1580 | `src/inventory/events_tests.rs` |
| 1576 | `tests/bpf_load_feasibility.rs` |
| 1557 | `src/discovery/flood_admission_tests.rs` |
| 1537 | `crates/manifest/src/identity.rs` |
| 1520 | `src/discovery/retained_member_tests.rs` |
| 1505 | `src/prearm_module.rs` |
| 1491 | `src/caller_metadata/presentation.rs` |
| 1473 | `src/discovery/inventory.rs` |
| 1461 | `tests/ux_journeys.rs` |
| 1460 | `src/metrics/k0_live_cells.rs` |
| 1456 | `tests/native_journal_roots.rs` |
| 1448 | `crates/discover/src/main.rs` |
| 1433 | `src/run_learned_tables_privileged_tests.rs` |
| 1427 | `src/discovery/export_linkage_tests.rs` |
| 1422 | `src/s1_tests/resource_probe.rs` |
| 1416 | `src/inventory/cbom/input.rs` |
| 1402 | `src/inventory/diff/input_tests.rs` |
| 1385 | `tests/identity_iter_standalone.rs` |
| 1361 | `tests/catalog_reader.rs` |
| 1345 | `src/caps.rs` |
| 1342 | `src/semantics_objects/recovery_cursor.rs` |
| 1314 | `src/attach/detailed_identity/tests.rs` |
| 1309 | `crates/manifest/src/validate.rs` |
| 1284 | `src/discovery/inventory_owner_tests.rs` |
| 1257 | `src/discovery/scan/tests/resume_matrix.rs` |
| 1250 | `src/attach/object_stop.rs` |
| 1248 | `src/pidns.rs` |
| 1235 | `tests/object_producer_adapters.rs` |
| 1230 | `src/manifest_getter_privileged_tests.rs` |
| 1216 | `src/attach/selected_detailed.rs` |
| 1198 | `crates/bpf-multi/src/lib.rs` * |
| 1186 | `tests/t7_adaptive_capacity.rs` |
| 1174 | `src/semantics_objects/tests/raw_disposition_tests.rs` |
| 1172 | `src/discovery/inventory_workload.rs` |
| 1157 | `tests/support/transport_boundaries.rs` |
| 1156 | `tests/prearm_watch_intervals.rs` |
| 1149 | `src/semantics_objects/journal/leaves.rs` |
| 1140 | `src/attach/native_retirement_fixture.rs` |
| 1134 | `src/attach/joint_cells_native_tests.rs` |
| 1134 | `tests/loader_gate_standalone.rs` |
| 1133 | `src/attach/inventory.rs` |
| 1132 | `src/inventory/diff/compare.rs` |
| 1131 | `src/discovery/loader_ack.rs` |
| 1110 | `src/attach/prearm_witness_tests.rs` |
| 1107 | `tests/identity_guards.rs` |
| 1086 | `src/attach/journal.rs` |
| 1086 | `src/attach/lifecycle_tests.rs` |
| 1061 | `src/attach/reexec_diagnostic.rs` |
| 1059 | `src/inventory/diagnostics.rs` |
| 1050 | `src/attach/inventory/tests.rs` |
| 1050 | `src/inventory/cbom/render.rs` |
| 1037 | `src/inventory/nullable_pairs_tests.rs` |
| 1015 | `tests/inventory_bpf_contracts.rs` |
| 1012 | `src/discovery/handle_table.rs` |
