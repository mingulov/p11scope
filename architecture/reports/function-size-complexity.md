<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Per-function length and complexity top 50 (v0.7.3 Task 1, report)

Base: v0.7.2 tag `01aff5baf` plus this lane's guardrails (no product
changes). Tool: `rust-code-analysis-cli 0.0.25` (user-local
`cargo install --locked`, this lane).

Method: `rust-code-analysis-cli -p <446 files: 442 in-scope .rs plus 4 out-of-scope build_support/scripts> -m -O json
-j 2`, one JSON object per file. Length is the function span in
lines (`end_line - start_line + 1`); rca's `sloc` equals the span on
every row below, so it is not repeated. Complexity is rca's
cyclomatic sum and cognitive sum per function. 69,260 functions in
scope. The `<anonymous>` rows are large closures nested inside the
named function above them (kept as reported; the outer function is
the exception — see `single-items-over-1000.md`).

## Top 50 by length (lines | cyclomatic | cognitive | location)

| Lines | Cyclomatic | Cognitive | Location |
|---|---|---|---|
| 2386 | 64 | 24 | `src/discovery/engine_tests.rs:106519` `stop_then_read_sites_settle_before_sigstop` |
| 2118 | 1 | 0 | `tests/receipt_build_subjects.rs:3210` `discover_input_v1_candidate_only_rejects_final_review_gaps` |
| 1850 | 349 | 498 | `src/discovery/scan.rs:10078` `scan_view_examined_mode` |
| 1759 | 250 | 215 | `src/run.rs:9873` `capture_profile` |
| 1719 | 355 | 530 | `src/plan.rs:5578` `merge` |
| 1657 | 223 | 359 | `src/inventory/semantics/joint/machine.rs:3665` `advance` |
| 1632 | 53 | 38 | `tests/receipt_build_subjects.rs:5617` `bs2b_s9_fcntl_experiment_normalization_privacy_contracts` |
| 1619 | 288 | 256 | `src/discovery/engine.rs:39143` `refresh_inventory_inner` |
| 1531 | 101 | 94 | `tests/receipt_build_subjects.rs:7251` `bs2b_s9_native_ptrace_lifecycle_contracts` |
| 1348 | 154 | 108 | `src/inventory/joint_stop_races_privileged_tests.rs:4895` `seal_cell_across_stop` |
| 1346 | 193 | 221 | `src/run.rs:11937` `capture_trace` |
| 1295 | 187 | 220 | `src/run.rs:11986` `<anonymous>` (nested in `capture_trace`) |
| 1156 | 237 | 266 | `src/discovery/engine.rs:21857` `apply_candidate_inner` |
| 1125 | 59 | 11 | `src/inventory/semantics_tests.rs:9482` `automatic_exec_recovery_budget_failure_and_stop_are_finite` |
| 1118 | 194 | 265 | `src/inventory/present.rs:4985` `render_snapshot_inner` |
| 1087 | 52 | 40 | `src/key_operation_tests.rs:9787` `key_operation_schema_contract` |
| 1042 | 130 | 60 | `src/inventory/privileged_tests.rs:9732` `privileged_joint_absence_and_s1only_siblings_lp64` |
| 1024 | 63 | 38 | `src/discovery/pressure_native_tests.rs:8384` `pressure_live256_all_blocked_twin_refuses_once` |
| 1005 | 6 | 2 | `tests/receipt_build_subjects.rs:1265` `discover_input_v1_candidate_only_rejects_confirmed_green_gaps` |
| 936 | 1 | 0 | `tests/receipt_build_subjects.rs:2272` `discover_input_v1_candidate_only_rejects_reset_gaps` |
| 916 | 33 | 14 | `src/discovery/inventory_coordinator.rs:43624` `automatic_exec_cgroup_successor_requires_fresh_end_permit` |
| 882 | 4 | 3 | `src/discovery/pressure_native_tests.rs:2483` `suffix_tick_verdict_classifies_typed_suffix_census` |
| 839 | 153 | 238 | `src/inventory/cbom/input.rs:435` `convert_inventory` |
| 814 | 160 | 190 | `src/discovery/inventory_coordinator/semantics.rs:3909` `prepare_semantic_batch` |
| 775 | 32 | 18 | `src/discovery/inventory_coordinator.rs:41693` `automatic_exec_successor_keeps_original_custody` |
| 773 | 89 | 122 | `src/discovery/engine.rs:10571` `discover_plan` |
| 751 | 127 | 82 | `src/inventory/mod.rs:2055` `run_with_terminal_budget` |
| 749 | 129 | 200 | `src/inventory/capture.rs:4173` `run_classic_finalizing` |
| 743 | 122 | 132 | `src/discovery/engine.rs:25533` `process_validated_loader_scan` |
| 724 | 93 | 158 | `tests/object_journal_contracts.rs:2626` `object_journal_every_reason_has_an_emitter_or_a_reservation` |
| 716 | 68 | 22 | `src/inventory/privileged_tests.rs:7597` `privileged_joint_first_birth_q2_and_stop_lp64` |
| 716 | 111 | 88 | `tests/artifact_contracts.rs:29646` `hosted_pipeline_names_every_unrun_privileged_lane` |
| 697 | 28 | 32 | `src/discovery/engine_tests.rs:42242` `publish_deferral_matches_full_publication_step_for_step` |
| 660 | 95 | 184 | `src/discovery/inventory_coordinator.rs:16149` `prepare_physical_publication` |
| 659 | 54 | 51 | `src/s1_tests.rs:2125` `assert_four_way_semantic_agreement` |
| 650 | 74 | 34 | `src/discovery/engine_tests.rs:10870` `exit_mappings_live_cgroup_split_and_default_twin` |
| 646 | 60 | 21 | `src/inventory/privileged_tests.rs:8398` `privileged_joint_promotion_a_to_b_lp64` |
| 641 | 107 | 129 | `src/discovery/engine.rs:4083` `merge_current` |
| 637 | 170 | 157 | `build.rs:637` `build_variant_with_proof` |
| 633 | 39 | 35 | `src/discovery/engine_tests.rs:105871` `sleep_spawns_hold_a_guard_or_exemption` |
| 622 | 34 | 40 | `src/key_operation_tests.rs:14209` `key_operation_kem_adapter_reads_reach_original_wire_and_commit` |
| 605 | 119 | 140 | `src/discovery/inventory_coordinator.rs:13716` `reconcile_count_eligibility` |
| 589 | 36 | 24 | `src/semantic_capture/tests/custody_chain_tests/joint_cells_machine.rs:2496` `mixed_image_and_exact_refusal_pending` |
| 581 | 101 | 43 | `src/inventory/manifest_e2e_tests.rs:2319` `scale4097_inner` |
| 575 | 121 | 145 | `src/render.rs:4990` `cause_fragments` |
| 574 | 103 | 75 | `src/inspect_system.rs:2797` `assemble` |
| 566 | 87 | 78 | `src/semantics_objects/journal.rs:13815` `convert_and_settle` |
| 557 | 118 | 103 | `src/discovery/engine.rs:23548` `finalize_candidate` |
| 551 | 76 | 73 | `src/discovery/engine.rs:12816` `rebuild_discovered` |
| 547 | 61 | 79 | `src/run.rs:12717` `<anonymous>` |

## Top 50 by cyclomatic complexity (cyclomatic | lines | cognitive | location)

| Cyclomatic | Lines | Cognitive | Location |
|---|---|---|---|
| 465 | 468 | 1 | `src/mechanism_names.rs:30` `official_mechanism_name` |
| 355 | 1719 | 530 | `src/plan.rs:5578` `merge` |
| 349 | 1850 | 498 | `src/discovery/scan.rs:10078` `scan_view_examined_mode` |
| 288 | 1619 | 256 | `src/discovery/engine.rs:39143` `refresh_inventory_inner` |
| 250 | 1759 | 215 | `src/run.rs:9873` `capture_profile` |
| 237 | 1156 | 266 | `src/discovery/engine.rs:21857` `apply_candidate_inner` |
| 223 | 1657 | 359 | `src/inventory/semantics/joint/machine.rs:3665` `advance` |
| 194 | 1118 | 265 | `src/inventory/present.rs:4985` `render_snapshot_inner` |
| 193 | 1346 | 221 | `src/run.rs:11937` `capture_trace` |
| 187 | 1295 | 220 | `src/run.rs:11986` `<anonymous>` (nested in `capture_trace`) |
| 170 | 637 | 157 | `build.rs:637` `build_variant_with_proof` |
| 164 | 408 | 128 | `src/cli.rs:2018` `parse_inventory` |
| 162 | 322 | 54 | `src/plan.rs:9595` `measure_one` |
| 160 | 814 | 190 | `src/discovery/inventory_coordinator/semantics.rs:3909` `prepare_semantic_batch` |
| 154 | 1348 | 108 | `src/inventory/joint_stop_races_privileged_tests.rs:4895` `seal_cell_across_stop` |
| 153 | 839 | 238 | `src/inventory/cbom/input.rs:435` `convert_inventory` |
| 143 | 483 | 65 | `src/attach.rs:8472` `prepare_inner_unlinked_with_object` |
| 130 | 1042 | 60 | `src/inventory/privileged_tests.rs:9732` `privileged_joint_absence_and_s1only_siblings_lp64` |
| 129 | 749 | 200 | `src/inventory/capture.rs:4173` `run_classic_finalizing` |
| 128 | 477 | 126 | `src/discovery/pause.rs:1102` `service_received` |
| 127 | 470 | 178 | `src/discovery/engine.rs:16691` `service_trace_images` |
| 127 | 751 | 82 | `src/inventory/mod.rs:2055` `run_with_terminal_budget` |
| 126 | 452 | 107 | `src/discovery/identity.rs:8807` `bind_one` |
| 125 | 377 | 124 | `src/plan.rs:10634` `reclaim_one` |
| 122 | 743 | 132 | `src/discovery/engine.rs:25533` `process_validated_loader_scan` |
| 121 | 575 | 145 | `src/render.rs:4990` `cause_fragments` |
| 120 | 432 | 130 | `src/discovery/inventory_count_eligibility.rs:1002` `advance` |
| 119 | 605 | 140 | `src/discovery/inventory_coordinator.rs:13716` `reconcile_count_eligibility` |
| 118 | 557 | 103 | `src/discovery/engine.rs:23548` `finalize_candidate` |
| 115 | 146 | 60 | `src/attach/instance.rs:1159` `copy_vma_proto_kind` |
| 113 | 446 | 86 | `src/discovery/engine.rs:29565` `process_selection_record_inner` |
| 113 | 160 | 4 | `src/inventory/diff/input.rs:1268` `parse_departed_use` |
| 111 | 716 | 88 | `tests/artifact_contracts.rs:29646` `hosted_pipeline_names_every_unrun_privileged_lane` |
| 110 | 283 | 53 | `src/attach.rs:8588` `<anonymous>` |
| 110 | 138 | 60 | `src/attach/instance.rs:1165` `<anonymous>` |
| 107 | 367 | 13 | `src/attach/inventory/activation/privileged_tests.rs:8710` `privileged_task4_detailed_physical_identity_controls` |
| 107 | 641 | 129 | `src/discovery/engine.rs:4083` `merge_current` |
| 105 | 411 | 146 | `crates/manifest/src/validate.rs:899` `validate_structure` |
| 104 | 258 | 30 | `src/attach/inventory.rs:163` `prepare_inner_flavor` |
| 104 | 427 | 148 | `src/inventory/capture.rs:3618` `poll_retained_classic` |
| 103 | 533 | 152 | `src/discovery/engine.rs:36054` `process_discovery_records` |
| 103 | 574 | 75 | `src/inspect_system.rs:2797` `assemble` |
| 102 | 253 | 50 | `src/discovery/identity.rs:6916` `advance` |
| 101 | 457 | 51 | `src/inventory/joint_stop_races_privileged_tests.rs:1943` `run_stop_offset` |
| 101 | 581 | 43 | `src/inventory/manifest_e2e_tests.rs:2319` `scale4097_inner` |
| 101 | 1531 | 94 | `tests/receipt_build_subjects.rs:7251` `bs2b_s9_native_ptrace_lifecycle_contracts` |
| 100 | 472 | 49 | `src/attach/inventory/activation/privileged_tests.rs:3384` `task4_detailed_identity_source_serialization_synthetic_bundle` |
| 100 | 332 | 148 | `src/discovery/engine.rs:44514` `step_graph_reclaim` |
| 99 | 541 | 138 | `src/plan.rs:3599` `extend_exact_prepared` |
| 98 | 448 | 94 | `src/attach/inventory/activation/privileged_tests.rs:5007` `task4_replay_files` |
