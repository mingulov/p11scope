<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `records`

Base: `810cadbdb751ea5e8ce71be73a9f28e5d1bbec4a` (v0.7.3 line tip).
Lane: `v073-beside-records`.

## Method

Machine-checked inventory in two parts. `src/records/callers.sh`
emits every site that names a mirrored old item (`MIRRORS.toml`), one
`path:line:tag:item` row, sorted; `D` marks declarations, `U` marks
uses. `src/records/callers.tsv` (3,224 rows over 73 files at base)
must equal that output byte for byte
(`records::tests::caller_inventory_is_exact`). Regenerate with
`src/records/callers.sh > src/records/callers.tsv` and review the
diff: a new caller joins the switch list, a lost one is a bug. The
tree must be clean at base line numbers; rebase shifts lines and the
list is regenerated in the same commit.

The PORTED table below grounds every `MIRRORS.toml` row for
`scripts/dev/mirror-check.py`: each row's `` `path:line` `` marker
sits on the old item's declaration keyword line, and the backticked
name is the mirrored item. Three-column hostenv shape.

## Switch notes (wave 4B)

- Name collisions the switch must not confuse: `UnknownReason` is
  declared twice (`caller_registry.rs:2804`, mirrored here, and
  `instances.rs:385`, a different enum about call instances);
  `RefusalKind` is declared twice (`plan.rs:414`, mirrored here, and
  the private copy at `inventory_attach_set.rs:2096`, deleted at the
  switch); `Skipped` rows include `DecodeVerdict::Skipped` arms in
  `scan.rs` and `scan_pass.rs`; `gap_classes` exists on both
  `Evidence` (mirrored here) and the caller registry (untouched).
- Private text matchers stay out of the live rows because no live
  test can call them; their files are on the switch list through
  their references to mirrored items: `present.rs`
  (`is_replaced_file_gap`, `is_foreign_root_reason`,
  `is_unreachable_process_reason`), `inspect_system.rs`
  (`is_capacity_refusal`, `is_unexamined_maps_reason`), `render.rs`
  (`is_view_capacity_exhaustion`, `is_scan_cap_selection`,
  `limit_skip_reason`, `is_mid_flight_pair`, `is_loader_context_pair`),
  and the private refusal copy in `inventory_attach_set.rs`. Their
  logic is ported into `records` and pinned through the public
  projection and classifier tests.
- Function-name recognition stays in `kinds`: `records::skip`
  takes the `kinds::function_id` verdict as an input, so no `C_*`
  literal appears in this module. The old `C_Sign` vectors keep
  pinning the old arms; the new arms are pinned through the verdict
  parameter, identical bodies and the schema goldens.
- `scan::Skipped` gains `kind` at the switch; every construction
  site in `callers.tsv` takes the kind. `render::SkippedOut`,
  `GapClass` and `GapClasses` are stable schema shapes and stay.
- Struct variants with private fields (`UseCoverage::Counted` and
  friends, `CoverageNote::Counted/Watched`) can only be built by the
  owner today; the switch lane extends the differential test to
  produced values (see `coverage.rs` module docs).

## Caller counts per file

| file | rows |
|---|---|
| `src/attach/instance_tests.rs` | 4 |
| `src/attach/inventory/activation/privileged_tests.rs` | 3 |
| `src/attach/prearm_witness.rs` | 1 |
| `src/discovery/async_global_tests.rs` | 21 |
| `src/discovery/attribution.rs` | 18 |
| `src/discovery/caller_registry.rs` | 177 |
| `src/discovery/carried_fix3_tests.rs` | 2 |
| `src/discovery/cgroup_native_owner_tests.rs` | 1 |
| `src/discovery/cold_view_tests.rs` | 1 |
| `src/discovery/demotion_retirement_tests.rs` | 2 |
| `src/discovery/engine.rs` | 237 |
| `src/discovery/engine_tests.rs` | 340 |
| `src/discovery/export_linkage_tests.rs` | 4 |
| `src/discovery/handle_table.rs` | 32 |
| `src/discovery/identity.rs` | 307 |
| `src/discovery/instances.rs` | 34 |
| `src/discovery/instances_tests.rs` | 70 |
| `src/discovery/inventory.rs` | 1 |
| `src/discovery/inventory_attach_set.rs` | 17 |
| `src/discovery/inventory_claims_tests.rs` | 3 |
| `src/discovery/inventory_coordinator.rs` | 239 |
| `src/discovery/inventory_coordinator/semantics.rs` | 30 |
| `src/discovery/inventory_count_eligibility.rs` | 1 |
| `src/discovery/inventory_owner_tests.rs` | 5 |
| `src/discovery/member_stop.rs` | 10 |
| `src/discovery/pause.rs` | 2 |
| `src/discovery/pressure_native_tests.rs` | 16 |
| `src/discovery/publication_tests.rs` | 1 |
| `src/discovery/retained_member_tests.rs` | 2 |
| `src/discovery/scan.rs` | 405 |
| `src/discovery/scan_kthread_tests.rs` | 4 |
| `src/discovery/scan_pass.rs` | 89 |
| `src/discovery/sweep_attribution.rs` | 12 |
| `src/discovery/sweep_attribution_tests.rs` | 2 |
| `src/discovery/sweep_shards_tests.rs` | 10 |
| `src/fd_budget.rs` | 1 |
| `src/inspect.rs` | 15 |
| `src/inspect_system.rs` | 85 |
| `src/inspect_system/inventory_cgroup.rs` | 20 |
| `src/inventory/capture.rs` | 2 |
| `src/inventory/capture_tests.rs` | 32 |
| `src/inventory/dashboard_tests.rs` | 14 |
| `src/inventory/edge_stream_tests.rs` | 8 |
| `src/inventory/events.rs` | 2 |
| `src/inventory/mod.rs` | 9 |
| `src/inventory/nullable_pairs_tests.rs` | 9 |
| `src/inventory/present.rs` | 67 |
| `src/inventory/present_tests.rs` | 96 |
| `src/inventory/privileged_tests.rs` | 11 |
| `src/inventory/privileged_tests/operator_diagnostics_wrap.rs` | 7 |
| `src/inventory/promotion/lifecycle.rs` | 2 |
| `src/inventory/semantics_tests.rs` | 8 |
| `src/inventory/semantics_tests/initial_coverage.rs` | 5 |
| `src/metrics.rs` | 1 |
| `src/plan.rs` | 197 |
| `src/process.rs` | 20 |
| `src/process/view_filesystem.rs` | 3 |
| `src/render.rs` | 333 |
| `src/run.rs` | 89 |
| `src/run/capture_loop_tests.rs` | 7 |
| `src/s1_tests.rs` | 3 |
| `src/semantic_capture.rs` | 11 |
| `src/semantic_capture/tests.rs` | 43 |
| `src/semantic_capture/tests/custody_chain_tests/joint_audit_fanout.rs` | 4 |
| `src/semantic_capture/tests/custody_chain_tests/owner_admission/initial_coverage.rs` | 4 |
| `src/semantic_capture/tests/custody_chain_tests/sem2_feed.rs` | 2 |
| `src/semantics_objects/joint_driver.rs` | 3 |
| `src/trace.rs` | 1 |
| `tests/artifact_contracts.rs` | 2 |
| `tests/cross_command_capture.rs` | 1 |
| `tests/e16_execution_surfaces.rs` | 1 |
| `tests/prearm_witness_cli.rs` | 2 |
| `tests/system_scope.rs` | 1 |

## Ported items

One row per `MIRRORS.toml` row. The marker sits on the old item's
declaration keyword line; the backticked name is the mirrored item.

| site | notes | disposition |
|---|---|---|
| `src/plan.rs:414` `RefusalKind` | plan refusal kind, 7 variants | PORTED (`records::refusal::RefusalKind`) |
| `src/plan.rs:336` `is_growth_omission` | growth omission prefix test | PORTED (`records::refusal::is_growth_omission`) |
| `src/plan.rs:343` `is_closure_array_refusal` | closure marker test | PORTED (`records::refusal::is_closure_array_refusal`) |
| `src/plan.rs:392` `is_closure_awaiting_publication` | unpublished closure test | PORTED (`records::refusal::is_closure_awaiting_publication`) |
| `src/plan.rs:402` `skip_is_found_provider` | found-provider test | PORTED (`records::refusal::skip_is_found_provider`) |
| `src/plan.rs:451` `is_capacity_lowering` | lowering head test | PORTED (`records::refusal::is_capacity_lowering`) |
| `src/plan.rs:461` `is_closure_array_prefix` | closure prefix test | PORTED (`records::refusal::is_closure_array_prefix`) |
| `src/plan.rs:471` `is_provider_prefix` | provider prefix test | PORTED (`records::refusal::is_provider_prefix`) |
| `src/plan.rs:480` `is_provider_partial` | provider partial test | PORTED (`records::refusal::is_provider_partial`) |
| `src/plan.rs:491` `is_partial_coverage` | partial coverage test | PORTED (`records::refusal::is_partial_coverage`) |
| `src/plan.rs:600` `growth_omitted_count` | omission count reader | PORTED (`records::refusal::growth_omitted_count`) |
| `src/plan.rs:612` `whole_refusal_needed_count` | whole demand reader | PORTED (`records::refusal::whole_refusal_needed_count`) |
| `src/plan.rs:626` `capacity_lowered_count` | lowered count reader | PORTED (`records::refusal::capacity_lowered_count`) |
| `src/plan.rs:356` `CLOSURE_ARRAY_NOTE_DETAILED` | detailed closure note | PORTED (`records::refusal::CLOSURE_ARRAY_NOTE_DETAILED`) |
| `src/plan.rs:363` `CLOSURE_ARRAY_NOTE_WHOLE` | whole closure note | PORTED (`records::refusal::CLOSURE_ARRAY_NOTE_WHOLE`) |
| `src/discovery/scan.rs:3986` `Skipped` | untyped skip record, gains kind | PORTED (`records::skip::SkipKind`) |
| `src/discovery/scan.rs:231` `REPLACED_PROVIDER_REASON` | replaced provider sentence | PORTED (`records::skip::REPLACED_PROVIDER_REASON`) |
| `src/discovery/scan.rs:233` `MAPS_CEILING_REASON` | maps byte ceiling | PORTED (`records::skip::MAPS_CEILING_REASON`) |
| `src/discovery/scan.rs:235` `MAPS_ENTRY_CEILING_REASON` | maps entry ceiling | PORTED (`records::skip::MAPS_ENTRY_CEILING_REASON`) |
| `src/discovery/scan.rs:237` `MOUNTINFO_CEILING_REASON` | mountinfo byte ceiling | PORTED (`records::skip::MOUNTINFO_CEILING_REASON`) |
| `src/discovery/scan.rs:239` `MOUNTINFO_ENTRY_CEILING_REASON` | mountinfo entry ceiling | PORTED (`records::skip::MOUNTINFO_ENTRY_CEILING_REASON`) |
| `src/discovery/scan.rs:244` `MOUNTINFO_RESUME_REASON` | parked read resumes | PORTED (`records::skip::MOUNTINFO_RESUME_REASON`) |
| `src/discovery/scan.rs:247` `MOUNTINFO_PARK_REFUSED_REASON` | parked read discarded | PORTED (`records::skip::MOUNTINFO_PARK_REFUSED_REASON`) |
| `src/discovery/scan.rs:251` `MOUNTINFO_GENERATION_CHANGED_REASON` | parked read restarts | PORTED (`records::skip::MOUNTINFO_GENERATION_CHANGED_REASON`) |
| `src/discovery/scan.rs:158` `IO_CEILING_REASON` | attempted-I/O ceiling | PORTED (`records::skip::IO_CEILING_REASON`) |
| `src/discovery/scan.rs:163` `PER_OBJECT_ALLOWANCE_REASON` | per-object allowance | PORTED (`records::skip::PER_OBJECT_ALLOWANCE_REASON`) |
| `src/discovery/scan.rs:165` `WORK_CEILING_REASON` | work ceiling | PORTED (`records::skip::WORK_CEILING_REASON`) |
| `src/discovery/scan.rs:167` `SCAN_DEADLINE_REASON` | scan deadline | PORTED (`records::skip::SCAN_DEADLINE_REASON`) |
| `src/discovery/scan.rs:169` `SCAN_CLOCK_REASON` | clock failure | PORTED (`records::skip::SCAN_CLOCK_REASON`) |
| `src/discovery/scan.rs:171` `TABLE_WINDOW_CEILING_REASON` | table window ceiling | PORTED (`records::skip::TABLE_WINDOW_CEILING_REASON`) |
| `src/discovery/scan.rs:173` `INTERFACE_WINDOW_CEILING_REASON` | interface window ceiling | PORTED (`records::skip::INTERFACE_WINDOW_CEILING_REASON`) |
| `src/discovery/scan.rs:175` `COLLECTION_STOP_REASON` | collection stop | PORTED (`records::skip::COLLECTION_STOP_REASON`) |
| `src/discovery/scan.rs:180` `NO_TABLE_FOUND_MARKER` | no-table marker | PORTED (`records::skip::NO_TABLE_FOUND_MARKER`) |
| `src/discovery/scan.rs:224` `HINT_NOT_MAPPED_REASON` | hint absent | PORTED (`records::skip::HINT_NOT_MAPPED_REASON`) |
| `src/discovery/scan.rs:225` `NO_ABSOLUTE_PATHNAME_REASON` | maps pathname gap | PORTED (`records::skip::NO_ABSOLUTE_PATHNAME_REASON`) |
| `src/discovery/scan.rs:9466` `INITIAL_MAPS_UNAVAILABLE_REASON` | initial bracket refusal | PORTED (`records::skip::INITIAL_MAPS_UNAVAILABLE_REASON`) |
| `src/discovery/scan.rs:9464` `FINAL_MAPS_UNAVAILABLE_REASON` | final bracket refusal | PORTED (`records::skip::FINAL_MAPS_UNAVAILABLE_REASON`) |
| `src/discovery/scan.rs:9468` `SCAN_GENERATION_CHANGED_REASON` | generation refusal | PORTED (`records::skip::SCAN_GENERATION_CHANGED_REASON`) |
| `src/discovery/scan.rs:9473` `ScanStopKind` | stop kind, 4 variants | PORTED (`records::skip::ScanStopKind`) |
| `src/discovery/scan.rs:9547` `scan_stop_kind` | stop provenance owner | PORTED (`records::skip::scan_stop_kind`) |
| `src/discovery/scan.rs:9568` `is_work_ceiling_stop` | work-ceiling test | PORTED (`records::skip::is_work_ceiling_stop`) |
| `src/discovery/scan.rs:8324` `is_capture_budget_stop_reason` | typed budget latch | PORTED (`records::skip::is_capture_budget_stop_reason`) |
| `src/discovery/scan.rs:8312` `names_capture_budget_stop` | budget stop names | PORTED (`records::skip::names_capture_budget_stop`) |
| `src/discovery/scan.rs:211` `no_table_found_reason` | no-table producer | PORTED (`records::skip::no_table_found_reason`) |
| `src/discovery/scan.rs:9498` `mount_table_read_reason` | mount read producer | PORTED (`records::skip::mount_table_read_reason`) |
| `src/discovery/scan.rs:9503` `parse_mount_table_read_reason` | mount read parser | PORTED (`records::skip::parse_mount_table_read_reason`) |
| `src/render.rs:2354` `capture_skipped_out` | capture projection | PORTED (`records::skip::project_skip`) |
| `src/render.rs:214` `NULL_POINTER_REASON` | null entry reason | PORTED (`records::skip::NULL_POINTER_REASON`) |
| `src/render.rs:2065` `COVERAGE_RETIRED_SUBJECT` | retired coverage subject | PORTED (`records::skip::COVERAGE_RETIRED_SUBJECT`) |
| `src/render.rs:2066` `COVERAGE_RETIRED_REASON` | retired coverage reason | PORTED (`records::skip::COVERAGE_RETIRED_REASON`) |
| `src/render.rs:2068` `RUN_TREE_SUBJECT` | run-tree subject | PORTED (`records::skip::RUN_TREE_SUBJECT`) |
| `src/render.rs:2069` `RUN_TREE_SURVIVORS` | run-tree survivors | PORTED (`records::skip::RUN_TREE_SURVIVORS`) |
| `src/render.rs:2070` `RUN_TREE_DEGRADED` | run-tree degraded | PORTED (`records::skip::RUN_TREE_DEGRADED`) |
| `src/render.rs:2071` `RUN_TREE_MEMBERSHIP_UNKNOWN` | run-tree membership | PORTED (`records::skip::RUN_TREE_MEMBERSHIP_UNKNOWN`) |
| `src/render.rs:2075` `PAUSE_SKIP_SUBJECT` | pause subject | PORTED (`records::skip::PAUSE_SKIP_SUBJECT`) |
| `src/render.rs:2076` `PAUSE_ARM_FAILED_REASON` | pause arm failure | PORTED (`records::skip::PAUSE_ARM_FAILED_REASON`) |
| `src/render.rs:2078` `PAUSE_RELEASE_UNPROVEN_REASON` | pause release unproven | PORTED (`records::skip::PAUSE_RELEASE_UNPROVEN_REASON`) |
| `src/render.rs:2081` `MEMBER_STOP_SKIP_SUBJECT` | first-map stop subject | PORTED (`records::skip::MEMBER_STOP_SKIP_SUBJECT`) |
| `src/render.rs:2082` `MEMBER_STOP_UNAVAILABLE_REASON` | first-map stop gap | PORTED (`records::skip::MEMBER_STOP_UNAVAILABLE_REASON`) |
| `src/render.rs:2091` `LEARNED_SKIP_SUBJECT` | learned subject | PORTED (`records::skip::LEARNED_SKIP_SUBJECT`) |
| `src/render.rs:2092` `LEARNED_FIRST_RUN_REASON` | learned first run | PORTED (`records::skip::LEARNED_FIRST_RUN_REASON`) |
| `src/render.rs:2094` `LEARNED_OVERFLOW_REASON` | learned overflow | PORTED (`records::skip::LEARNED_OVERFLOW_REASON`) |
| `src/render.rs:2096` `LEARNED_CAP_REASON` | learned file cap | PORTED (`records::skip::LEARNED_CAP_REASON`) |
| `src/render.rs:2098` `LEARNED_TABLE_CAP_REASON` | learned table cap | PORTED (`records::skip::LEARNED_TABLE_CAP_REASON`) |
| `src/render.rs:2099` `LEARNED_TABLE_UNBOUND_REASON` | learned unbound | PORTED (`records::skip::LEARNED_TABLE_UNBOUND_REASON`) |
| `src/render.rs:2101` `LEARNED_UNAVAILABLE_REASON` | learned unavailable | PORTED (`records::skip::LEARNED_UNAVAILABLE_REASON`) |
| `src/render.rs:2103` `LEARNED_REPLACED_DELETED_REASON` | learned replaced | PORTED (`records::skip::LEARNED_REPLACED_DELETED_REASON`) |
| `src/render.rs:2105` `LEARNED_DISABLED_REASON` | learned disabled | PORTED (`records::skip::LEARNED_DISABLED_REASON`) |
| `src/render.rs:2106` `LEARNED_MOUNT_NAMESPACE_REASON` | learned mount ns | PORTED (`records::skip::LEARNED_MOUNT_NAMESPACE_REASON`) |
| `src/render.rs:2107` `LEARNED_UNMARKED_REASON` | learned unmarked | PORTED (`records::skip::LEARNED_UNMARKED_REASON`) |
| `src/render.rs:2108` `LEARNED_UNJOINED_REASON` | learned unjoined | PORTED (`records::skip::LEARNED_UNJOINED_REASON`) |
| `src/render.rs:2110` `LEARNED_NOTE_AMBIGUOUS_REASON` | learned ambiguous | PORTED (`records::skip::LEARNED_NOTE_AMBIGUOUS_REASON`) |
| `src/render.rs:2112` `LEARNED_NOTE_UNPINNED_REASON` | learned unpinned | PORTED (`records::skip::LEARNED_NOTE_UNPINNED_REASON`) |
| `src/render.rs:2124` `METRICS_SHORT_LIVED_SUBJECT` | metrics scope subject | PORTED (`records::skip::METRICS_SHORT_LIVED_SUBJECT`) |
| `src/render.rs:2125` `METRICS_SHORT_LIVED_REASON` | metrics scope reason | PORTED (`records::skip::METRICS_SHORT_LIVED_REASON`) |
| `src/render.rs:2910` `Evidence::gap_classes` | verdict gate vocabulary | PORTED (`records::coverage::GAP_CAUSES`) |
| `src/render.rs:153` `VERDICT_CLEAN_PROVEN` | clean proven label | PORTED (`records::coverage::VERDICT_CLEAN_PROVEN`) |
| `src/render.rs:154` `VERDICT_CLEAN_BUT_UNPROVEN` | clean unproven label | PORTED (`records::coverage::VERDICT_CLEAN_BUT_UNPROVEN`) |
| `src/render.rs:155` `VERDICT_CONCRETE_GAP` | concrete gap label | PORTED (`records::coverage::VERDICT_CONCRETE_GAP`) |
| `src/render.rs:159` `VERDICT_ATTRIBUTION_ONLY` | attribution label | PORTED (`records::coverage::VERDICT_ATTRIBUTION_ONLY`) |
| `src/discovery/inventory_coordinator.rs:234` `DEFERRED_ATTACH_SUBJECT` | deferred subject | PORTED (`records::deferral::DEFERRED_ATTACH_SUBJECT`) |
| `src/discovery/inventory_coordinator.rs:240` `is_deferral_receipt_reason` | receipt test | PORTED (`records::deferral::is_deferral_receipt_reason`) |
| `src/discovery/inventory_coordinator.rs:248` `is_deferral_folded_reason` | folded test | PORTED (`records::deferral::is_deferral_folded_reason`) |
| `src/discovery/handle_table.rs:141` `DeferredReason` | wait-site class | PORTED (`records::deferral::DeferredReason`) |
| `src/discovery/identity.rs:490` `PREARM_UNAVAILABLE_PREFIX` | prearm prefix | PORTED (`records::deferral::PREARM_UNAVAILABLE_PREFIX`) |
| `src/discovery/identity.rs:495` `is_prearm_unavailable_reason` | prearm family test | PORTED (`records::deferral::is_prearm_unavailable_reason`) |
| `src/discovery/identity.rs:509` `learned_pin_stage` | prearm stage map | PORTED (`records::deferral::prearm_stage`) |
| `src/discovery/engine.rs:1765` `WORK_INTERVAL_GAP_SUBJECT` | interval subject | PORTED (`records::deferral::WORK_INTERVAL_GAP_SUBJECT`) |
| `src/discovery/engine.rs:1766` `WORK_INTERVAL_GAP_REASON` | interval sentence | PORTED (`records::deferral::WORK_INTERVAL_GAP_REASON`) |
| `src/discovery/caller_registry.rs:2965` `CoverageNote` | staged note | PORTED (`records::coverage::CoverageNoteKind`) |
| `src/discovery/caller_registry.rs:2804` `UnknownReason` | unknown reasons | PORTED (`records::coverage::CoverageKind`) |
| `src/discovery/caller_registry.rs:2854` `UnknownReason::code` | machine code | PORTED (`records::coverage::CoverageKind::code`) |
| `src/discovery/caller_registry.rs:2874` `UnknownReason::detail` | reason detail | PORTED (`records::coverage::CoverageKind::detail`) |
| `src/discovery/caller_registry.rs:2884` `UnknownReason::text` | human wording | PORTED (`records::coverage::CoverageKind::text`) |
| `src/discovery/caller_registry.rs:2928` `UseCoverage` | edge coverage | PORTED (`records::coverage::UseCoverageKind`) |
| `src/discovery/caller_registry.rs:2948` `UseCoverage::state` | state label | PORTED (`records::coverage::UseCoverageKind::state`) |
| `src/discovery/caller_registry.rs:2957` `UseCoverage::is_witnessed` | witnessed test | PORTED (`records::coverage::UseCoverageKind::is_witnessed`) |
