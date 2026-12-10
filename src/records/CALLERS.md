<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `records`

Base: `810cadbdb751ea5e8ce71be73a9f28e5d1bbec4a` (v0.7.3 line tip).
Lane: `v073-beside-records`.

## Method

Machine-checked inventory in two parts. `src/records/callers.sh`
emits every site that names a mirrored old item (`MIRRORS.toml`), one
`path:line:tag:item` row, sorted; `U` marks proven uses, `R` marks
sites the probe refuses with a typed reason (`:<reason>`).
`src/records/callers.tsv` (3,315 rows over 124 files: 2,721 `U`,
594 `R`) must equal that output byte for byte
(`records::tests::caller_inventory_is_exact`, in the default
suite: a full probe takes about two hours through the shared
build queue). Regenerate with
`src/records/callers.sh --exclusions-out
src/records/method_exclusions.tsv > src/records/callers.tsv` and
review both diffs: a new caller joins the switch list, a lost one
is a bug. The tree must be clean at base line numbers; rebase
shifts lines and the list is regenerated in the same commit.

The inventory is built by the compiler, not by heuristics
(`callers_probe.py`): every mirrored item is renamed to a unique
probe name, imports resolving to it are rewritten (else broken
imports suppress use-site errors), and rustc runs over the valid
feature configs. Bare uses error where rustc resolved them;
`Scope::name` methods attribute through rustc's own E0599 (type,
method) pair across two runs (all-items plus methods-only).
Aliased or glob imports keep resolving a renamed type, so their
E0599s show probe-suffixed receivers and attribute to that scope
instead of refusing. Direct methods on renamed scopes suppress
in run A by construction, so the A/B cross-check covers
unmirrored scopes directly plus alias-mediated rows by subset,
and the genuinely suppressed rows ship as the typed
`method_exclusions.tsv` list instead (each corroborated
syntactically by `method_exclusions_are_call_sites`): of the
64 method `U` rows, 25 `Evidence::gap_classes` rows agree
directly across runs, no alias-mediated rows survive run A
(refused imports suppress the mediation paths), and 39 rows
on the five mirrored-scope methods are listed as
`suppressed-in-run-a`. Renaming a const turns its
pattern uses into bindings silently, so those resolve
structurally with visibility checks; bins, tests, examples and
benches never compile against the broken lib (cargo skips
dependents of failed units), so their imports and paths resolve
exactly through the module graph instead. Rust source structure
(declarations, impls, uses, modules, patterns, cfg regions,
macro spans) comes from real `syn` parses
(`records::parse_facts`), never text scans; methods are scoped
by their impl type and every row's item is exactly a MIRRORS
item. Mentions in code rustc never checks refuse with typed
reasons: platform-off cfg (evaluated per config and test
polarity), intra-doc links, doctests, uninvoked macro bodies,
macro-opaque positions, and files unreachable from any compiled
target. Anything else refuses (unrewritten imports, E0599
drift, scope mismatch, foreign spans, unclassifiable parses)
instead of guessing; there is no `M` bucket and no name-based
fallback. Declarations are not listed (the PORTED markers below
ground them); impl headers are declarations too.

Provably foreign same-named items stay absent: the
`instances::UnknownReason` twin, the private `RefusalKind` copy,
`DecodeVerdict::Skipped` variants, `CallerRegistry::gap_classes`,
`Promoter::state`, and every same-named foreign method call
(`status.code()` on process exits included: the receiver still
resolves, so no error names it). The fixture battery
(`probe_apply_pins_renames_verdicts_and_imports`,
`probe_parse_pins_error_attribution`,
`probe_parse_refuses_loudly`, `probe_scan_pins_refusal_rows`,
`probe_scan_shadow_drops_verified_macro_rows`,
`probe_patterns_pin_silent_const_uses`,
`probe_resolve_pins_use_paths`,
`probe_separate_pins_cross_crate_rows`, the refusal minis,
`caller_rows_name_mirrored_items`) pins each mechanism, and
`probe_real_tree_twins` pins the production twins: the
`reason.code()`/`reason.detail()` pair at
`inventory/mod.rs:11879` is listed, the foreign `ours.state()`
calls at `dashboard_tests.rs:3776,3814` are not.

The PORTED table below grounds every `MIRRORS.toml` row for
`scripts/dev/mirror-check.py`: each row's `` `path:line` `` marker
sits on the old item's declaration keyword line, and the backticked
name is the mirrored item. Three-column hostenv shape.

## Switch notes (wave 4B)

- Name collisions the probe already separates (no `U` rows for
  the foreign side): `UnknownReason` is declared twice
  (`caller_registry.rs:2804`, mirrored here, and `instances.rs:385`,
  a different enum about call instances; that file's 5 rows are
  refusals, not uses (3 doc-link, 2 refused-import));
  `RefusalKind` is declared twice
  (`plan.rs:414`, mirrored here, and the private copy at
  `inventory_attach_set.rs:2096`, deleted at the switch — that file
  is on the list through 2 genuine plan-function uses, and the
  deletion itself is still a switch step); `DecodeVerdict::Skipped`
  arms are not `scan::Skipped` rows; `gap_classes` exists on both
  `Evidence` (mirrored here) and the caller registry (untouched).
- `R` rows are refused-unproven, not callers: triage each at the
  switch. Most are mentions in never-compiled code (option-gated
  files, spikes, the separate BPF workspace); the rest are doc
  links, doctests, unexpanded macros, macro-opaque positions
  naming mirrored items, and refused imports
  (`use-scope-unmodeled`: a `use` inside an inline module or a
  block, or one the probe cannot resolve without guessing — the
  import is flagged once and its downstream mentions stay
  unlisted, so review the whole importing module). The beside
  module itself is wired (`#[cfg(test)] mod records;`) and
  compiles, so its differential tests contribute `U` rows like
  any other caller.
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
| `crates/devtools/cutscan/src/lib.rs` | 4 |
| `crates/devtools/cutscan/src/main.rs` | 2 |
| `crates/devtools/movecheck/src/collect.rs` | 28 |
| `crates/devtools/movecheck/src/fmtnorm.rs` | 10 |
| `crates/devtools/movecheck/src/git.rs` | 13 |
| `crates/devtools/movecheck/src/items.rs` | 1 |
| `crates/devtools/movecheck/src/main.rs` | 2 |
| `crates/devtools/movecheck/src/moves.rs` | 32 |
| `crates/devtools/movecheck/src/scan.rs` | 7 |
| `crates/devtools/movecheck/tests/cli.rs` | 43 |
| `crates/devtools/movecheck/tests/corpus.rs` | 12 |
| `crates/devtools/regroup/src/report.rs` | 1 |
| `crates/devtools/regroup/src/spec.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_badupdate_no/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_badupdate_no/head/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_extra_segment_no/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_extra_segment_no/head/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_headopaque_no/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_headopaque_no/head/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_keepmoved_ok/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_keepmoved_ok/head/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_ok/base/src/user.rs` | 2 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_ok/head/src/user.rs` | 2 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_opaqueline_no/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_opaqueline_no/head/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_pending_no/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_pending_no/head/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_quote_mangled_no/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_quote_mangled_no/head/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_unapplied_no/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/guard_unapplied_no/head/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/opaque_equal_ok/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/opaque_equal_ok/head/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/opaque_pair_no/base/src/user.rs` | 1 |
| `crates/devtools/regroup/tests/fixtures/corpus/opaque_pair_no/head/src/user.rs` | 1 |
| `crates/ebpf/src/main.rs` | 26 |
| `scripts/provider-matrix/static-embed/kryoptic-embed/src/main.rs` | 1 |
| `spike/slice1b2-kernel/src/main.rs` | 24 |
| `spike/slice1b2-loader-host/src/main.rs` | 12 |
| `src/attach/image_bank_proof.rs` | 11 |
| `src/attach/inventory/activation/privileged_tests.rs` | 3 |
| `src/discovery/async_global_tests.rs` | 20 |
| `src/discovery/attribution.rs` | 9 |
| `src/discovery/caller_registry.rs` | 2 |
| `src/discovery/caller_registry/limits_mutations.rs` | 2 |
| `src/discovery/caller_registry/module_records.rs` | 5 |
| `src/discovery/caller_registry/registry_apply.rs` | 3 |
| `src/discovery/caller_registry/registry_apply_edges.rs` | 1 |
| `src/discovery/caller_registry/registry_basics.rs` | 2 |
| `src/discovery/caller_registry/registry_coverage.rs` | 7 |
| `src/discovery/caller_registry/registry_intake.rs` | 11 |
| `src/discovery/caller_registry/registry_views.rs` | 15 |
| `src/discovery/caller_registry/tests/tests_absence.rs` | 12 |
| `src/discovery/caller_registry/tests/tests_coverage.rs` | 82 |
| `src/discovery/caller_registry/tests/tests_folded_counts.rs` | 16 |
| `src/discovery/caller_registry/unbound_records.rs` | 3 |
| `src/discovery/carried_fix3_tests.rs` | 2 |
| `src/discovery/cgroup_native_owner_tests.rs` | 1 |
| `src/discovery/cold_view_tests.rs` | 1 |
| `src/discovery/demotion_retirement_tests.rs` | 2 |
| `src/discovery/engine.rs` | 235 |
| `src/discovery/engine_tests.rs` | 343 |
| `src/discovery/exit_rescan.rs` | 4 |
| `src/discovery/export_linkage_tests.rs` | 3 |
| `src/discovery/handle_table.rs` | 31 |
| `src/discovery/identity.rs` | 291 |
| `src/discovery/instances.rs` | 5 |
| `src/discovery/inventory.rs` | 1 |
| `src/discovery/inventory_attach_set.rs` | 2 |
| `src/discovery/inventory_claims_tests.rs` | 3 |
| `src/discovery/inventory_coordinator.rs` | 136 |
| `src/discovery/inventory_coordinator/counts.rs` | 1 |
| `src/discovery/inventory_coordinator/fold.rs` | 2 |
| `src/discovery/inventory_coordinator/notes.rs` | 22 |
| `src/discovery/inventory_coordinator/semantics.rs` | 8 |
| `src/discovery/inventory_owner_tests.rs` | 5 |
| `src/discovery/member_stop.rs` | 10 |
| `src/discovery/pause.rs` | 2 |
| `src/discovery/pressure_native_tests.rs` | 16 |
| `src/discovery/publication_tests.rs` | 1 |
| `src/discovery/retained_member_tests.rs` | 2 |
| `src/discovery/scan.rs` | 368 |
| `src/discovery/scan_kthread_tests.rs` | 4 |
| `src/discovery/scan_pass.rs` | 82 |
| `src/discovery/sweep_attribution.rs` | 12 |
| `src/discovery/sweep_attribution_tests.rs` | 2 |
| `src/discovery/sweep_shards_tests.rs` | 10 |
| `src/fd_budget.rs` | 1 |
| `src/inspect.rs` | 9 |
| `src/inspect_system.rs` | 77 |
| `src/inspect_system/inventory_cgroup.rs` | 14 |
| `src/inventory/capture.rs` | 2 |
| `src/inventory/capture_tests.rs` | 24 |
| `src/inventory/dashboard_tests.rs` | 13 |
| `src/inventory/edge_stream_tests.rs` | 6 |
| `src/inventory/events.rs` | 2 |
| `src/inventory/mod.rs` | 10 |
| `src/inventory/nullable_pairs_tests.rs` | 9 |
| `src/inventory/present.rs` | 67 |
| `src/inventory/present_tests.rs` | 76 |
| `src/inventory/privileged_tests.rs` | 6 |
| `src/inventory/privileged_tests/operator_diagnostics_wrap.rs` | 3 |
| `src/inventory/promotion/lifecycle.rs` | 2 |
| `src/inventory/semantics_tests.rs` | 2 |
| `src/inventory/semantics_tests/initial_coverage.rs` | 5 |
| `src/metrics.rs` | 1 |
| `src/plan.rs` | 177 |
| `src/process.rs` | 20 |
| `src/process/view_filesystem.rs` | 3 |
| `src/records/catalogue.rs` | 61 |
| `src/records/coverage.rs` | 22 |
| `src/records/deferral.rs` | 28 |
| `src/records/gap.rs` | 3 |
| `src/records/refusal.rs` | 48 |
| `src/records/skip.rs` | 134 |
| `src/render.rs` | 298 |
| `src/run.rs` | 119 |
| `src/render.rs` | 282 |
| `src/run/account_display.rs` | 4 |
| `src/run/capture_loop_tests.rs` | 6 |
| `src/run/handoff.rs` | 2 |
| `src/run/handoff_seal.rs` | 38 |
| `src/run/launch_exec.rs` | 9 |
| `src/run/launch_run.rs` | 11 |
| `src/run/seal.rs` | 8 |
| `src/run/tests.rs` | 47 |
| `src/s1_tests.rs` | 3 |
| `src/semantic_capture/tests/custody_chain_tests/owner_admission/initial_coverage.rs` | 3 |
| `src/semantic_capture/tests/custody_chain_tests/sem2_feed.rs` | 1 |
| `src/semantics_objects/credit.rs` | 1 |
| `src/semantics_objects/journal.rs` | 1 |
| `src/trace.rs` | 1 |
| `tests/artifact_contracts.rs` | 1 |
| `tests/cross_command_capture.rs` | 1 |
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
| `src/discovery/scan.rs:4002` `Skipped` | untyped skip record, gains kind | PORTED (`records::skip::SkipKind`) |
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
| `src/discovery/scan.rs:9523` `INITIAL_MAPS_UNAVAILABLE_REASON` | initial bracket refusal | PORTED (`records::skip::INITIAL_MAPS_UNAVAILABLE_REASON`) |
| `src/discovery/scan.rs:9521` `FINAL_MAPS_UNAVAILABLE_REASON` | final bracket refusal | PORTED (`records::skip::FINAL_MAPS_UNAVAILABLE_REASON`) |
| `src/discovery/scan.rs:9525` `SCAN_GENERATION_CHANGED_REASON` | generation refusal | PORTED (`records::skip::SCAN_GENERATION_CHANGED_REASON`) |
| `src/discovery/scan.rs:9530` `ScanStopKind` | stop kind, 4 variants | PORTED (`records::skip::ScanStopKind`) |
| `src/discovery/scan.rs:9604` `scan_stop_kind` | stop provenance owner | PORTED (`records::skip::scan_stop_kind`) |
| `src/discovery/scan.rs:9625` `is_work_ceiling_stop` | work-ceiling test | PORTED (`records::skip::is_work_ceiling_stop`) |
| `src/discovery/scan.rs:8381` `is_capture_budget_stop_reason` | typed budget latch | PORTED (`records::skip::is_capture_budget_stop_reason`) |
| `src/discovery/scan.rs:8369` `names_capture_budget_stop` | budget stop names | PORTED (`records::skip::names_capture_budget_stop`) |
| `src/discovery/scan.rs:211` `no_table_found_reason` | no-table producer | PORTED (`records::skip::no_table_found_reason`) |
| `src/discovery/scan.rs:9555` `mount_table_read_reason` | mount read producer | PORTED (`records::skip::mount_table_read_reason`) |
| `src/discovery/scan.rs:9560` `parse_mount_table_read_reason` | mount read parser | PORTED (`records::skip::parse_mount_table_read_reason`) |
| `src/render.rs:2509` `capture_skipped_out` | capture projection | PORTED (`records::skip::project_skip`) |
| `src/render.rs:214` `NULL_POINTER_REASON` | null entry reason | PORTED (`records::skip::NULL_POINTER_REASON`) |
| `src/render.rs:2199` `COVERAGE_RETIRED_SUBJECT` | retired coverage subject | PORTED (`records::skip::COVERAGE_RETIRED_SUBJECT`) |
| `src/render.rs:2200` `COVERAGE_RETIRED_REASON` | retired coverage reason | PORTED (`records::skip::COVERAGE_RETIRED_REASON`) |
| `src/render.rs:2202` `RUN_TREE_SUBJECT` | run-tree subject | PORTED (`records::skip::RUN_TREE_SUBJECT`) |
| `src/render.rs:2203` `RUN_TREE_SURVIVORS` | run-tree survivors | PORTED (`records::skip::RUN_TREE_SURVIVORS`) |
| `src/render.rs:2204` `RUN_TREE_DEGRADED` | run-tree degraded | PORTED (`records::skip::RUN_TREE_DEGRADED`) |
| `src/render.rs:2205` `RUN_TREE_MEMBERSHIP_UNKNOWN` | run-tree membership | PORTED (`records::skip::RUN_TREE_MEMBERSHIP_UNKNOWN`) |
| `src/render.rs:2209` `PAUSE_SKIP_SUBJECT` | pause subject | PORTED (`records::skip::PAUSE_SKIP_SUBJECT`) |
| `src/render.rs:2210` `PAUSE_ARM_FAILED_REASON` | pause arm failure | PORTED (`records::skip::PAUSE_ARM_FAILED_REASON`) |
| `src/render.rs:2212` `PAUSE_RELEASE_UNPROVEN_REASON` | pause release unproven | PORTED (`records::skip::PAUSE_RELEASE_UNPROVEN_REASON`) |
| `src/render.rs:2215` `MEMBER_STOP_SKIP_SUBJECT` | first-map stop subject | PORTED (`records::skip::MEMBER_STOP_SKIP_SUBJECT`) |
| `src/render.rs:2216` `MEMBER_STOP_UNAVAILABLE_REASON` | first-map stop gap | PORTED (`records::skip::MEMBER_STOP_UNAVAILABLE_REASON`) |
| `src/render.rs:2225` `LEARNED_SKIP_SUBJECT` | learned subject | PORTED (`records::skip::LEARNED_SKIP_SUBJECT`) |
| `src/render.rs:2226` `LEARNED_FIRST_RUN_REASON` | learned first run | PORTED (`records::skip::LEARNED_FIRST_RUN_REASON`) |
| `src/render.rs:2228` `LEARNED_OVERFLOW_REASON` | learned overflow | PORTED (`records::skip::LEARNED_OVERFLOW_REASON`) |
| `src/render.rs:2230` `LEARNED_CAP_REASON` | learned file cap | PORTED (`records::skip::LEARNED_CAP_REASON`) |
| `src/render.rs:2232` `LEARNED_TABLE_CAP_REASON` | learned table cap | PORTED (`records::skip::LEARNED_TABLE_CAP_REASON`) |
| `src/render.rs:2233` `LEARNED_TABLE_UNBOUND_REASON` | learned unbound | PORTED (`records::skip::LEARNED_TABLE_UNBOUND_REASON`) |
| `src/render.rs:2235` `LEARNED_UNAVAILABLE_REASON` | learned unavailable | PORTED (`records::skip::LEARNED_UNAVAILABLE_REASON`) |
| `src/render.rs:2237` `LEARNED_REPLACED_DELETED_REASON` | learned replaced | PORTED (`records::skip::LEARNED_REPLACED_DELETED_REASON`) |
| `src/render.rs:2239` `LEARNED_DISABLED_REASON` | learned disabled | PORTED (`records::skip::LEARNED_DISABLED_REASON`) |
| `src/render.rs:2240` `LEARNED_MOUNT_NAMESPACE_REASON` | learned mount ns | PORTED (`records::skip::LEARNED_MOUNT_NAMESPACE_REASON`) |
| `src/render.rs:2241` `LEARNED_UNMARKED_REASON` | learned unmarked | PORTED (`records::skip::LEARNED_UNMARKED_REASON`) |
| `src/render.rs:2242` `LEARNED_UNJOINED_REASON` | learned unjoined | PORTED (`records::skip::LEARNED_UNJOINED_REASON`) |
| `src/render.rs:2244` `LEARNED_NOTE_AMBIGUOUS_REASON` | learned ambiguous | PORTED (`records::skip::LEARNED_NOTE_AMBIGUOUS_REASON`) |
| `src/render.rs:2246` `LEARNED_NOTE_UNPINNED_REASON` | learned unpinned | PORTED (`records::skip::LEARNED_NOTE_UNPINNED_REASON`) |
| `src/render.rs:2258` `METRICS_SHORT_LIVED_SUBJECT` | metrics scope subject | PORTED (`records::skip::METRICS_SHORT_LIVED_SUBJECT`) |
| `src/render.rs:2259` `METRICS_SHORT_LIVED_REASON` | metrics scope reason | PORTED (`records::skip::METRICS_SHORT_LIVED_REASON`) |
| `src/render.rs:3121` `Evidence::gap_classes` | verdict gate vocabulary | PORTED (`records::coverage::GAP_CAUSES`) |
| `src/render.rs:153` `VERDICT_CLEAN_PROVEN` | clean proven label | PORTED (`records::coverage::VERDICT_CLEAN_PROVEN`) |
| `src/render.rs:154` `VERDICT_CLEAN_BUT_UNPROVEN` | clean unproven label | PORTED (`records::coverage::VERDICT_CLEAN_BUT_UNPROVEN`) |
| `src/render.rs:155` `VERDICT_CONCRETE_GAP` | concrete gap label | PORTED (`records::coverage::VERDICT_CONCRETE_GAP`) |
| `src/render.rs:159` `VERDICT_ATTRIBUTION_ONLY` | attribution label | PORTED (`records::coverage::VERDICT_ATTRIBUTION_ONLY`) |
| `src/discovery/inventory_coordinator.rs:255` `DEFERRED_ATTACH_SUBJECT` | deferred subject | PORTED (`records::deferral::DEFERRED_ATTACH_SUBJECT`) |
| `src/discovery/inventory_coordinator.rs:261` `is_deferral_receipt_reason` | receipt test | PORTED (`records::deferral::is_deferral_receipt_reason`) |
| `src/discovery/inventory_coordinator.rs:269` `is_deferral_folded_reason` | folded test | PORTED (`records::deferral::is_deferral_folded_reason`) |
| `src/discovery/handle_table.rs:141` `DeferredReason` | wait-site class | PORTED (`records::deferral::DeferredReason`) |
| `src/discovery/identity/prearm_pin.rs:26` `PREARM_UNAVAILABLE_PREFIX` | prearm prefix | PORTED (`records::deferral::PREARM_UNAVAILABLE_PREFIX`) |
| `src/discovery/identity/prearm_pin.rs:31` `is_prearm_unavailable_reason` | prearm family test | PORTED (`records::deferral::is_prearm_unavailable_reason`) |
| `src/discovery/identity/prearm_pin.rs:45` `learned_pin_stage` | prearm stage map | PORTED (`records::deferral::prearm_stage`) |
| `src/run.rs:5293` `HANDOFF_REASON_STEP_PROFILE` | seal step profile | PORTED (`records::skip::HANDOFF_REASON_STEP_PROFILE`) |
| `src/run.rs:5294` `HANDOFF_REASON_STEP_TRACE` | seal step trace | PORTED (`records::skip::HANDOFF_REASON_STEP_TRACE`) |
| `src/run.rs:5295` `HANDOFF_REASON_IDENTITY` | seal identity | PORTED (`records::skip::HANDOFF_REASON_IDENTITY`) |
| `src/run.rs:5297` `HANDOFF_REASON_TAIL_RETIRE` | seal tail retire | PORTED (`records::skip::HANDOFF_REASON_TAIL_RETIRE`) |
| `src/run.rs:5299` `HANDOFF_REASON_TAIL_CANCELLED` | seal tail cancelled | PORTED (`records::skip::HANDOFF_REASON_TAIL_CANCELLED`) |
| `src/run.rs:5303` `HANDOFF_REASON_TAIL_DEADLINE` | seal tail deadline | PORTED (`records::skip::HANDOFF_REASON_TAIL_DEADLINE`) |
| `src/run.rs:5305` `HANDOFF_REASON_TAIL_DRAIN` | seal tail drain | PORTED (`records::skip::HANDOFF_REASON_TAIL_DRAIN`) |
| `src/run.rs:5307` `HANDOFF_REASON_EVENTS_DRAIN` | seal events drain | PORTED (`records::skip::HANDOFF_REASON_EVENTS_DRAIN`) |
| `src/run.rs:5309` `HANDOFF_REASON_EVENTS_OPEN` | seal events open | PORTED (`records::skip::HANDOFF_REASON_EVENTS_OPEN`) |
| `src/run.rs:5311` `HANDOFF_REASON_COUNTER` | seal counter | PORTED (`records::skip::HANDOFF_REASON_COUNTER`) |
| `src/run.rs:5312` `HANDOFF_REASON_RING_LOSS` | seal ring loss | PORTED (`records::skip::HANDOFF_REASON_RING_LOSS`) |
| `src/run.rs:5313` `HANDOFF_REASON_KERNEL` | seal kernel | PORTED (`records::skip::HANDOFF_REASON_KERNEL`) |
| `src/run.rs:5317` `HANDOFF_GAP_PROVIDER_IDENTITY` | handoff identity subject | PORTED (`records::skip::HANDOFF_GAP_PROVIDER_IDENTITY`) |
| `src/run.rs:5318` `HANDOFF_GAP_ORIGINAL_ROOT_TAIL` | handoff tail subject | PORTED (`records::skip::HANDOFF_GAP_ORIGINAL_ROOT_TAIL`) |
| `src/run.rs:5319` `HANDOFF_GAP_EVENTS_DRAIN` | handoff events subject | PORTED (`records::skip::HANDOFF_GAP_EVENTS_DRAIN`) |
| `src/run.rs:5320` `HANDOFF_GAP_COUNTER_COLLECTION` | handoff counter subject | PORTED (`records::skip::HANDOFF_GAP_COUNTER_COLLECTION`) |
| `src/run.rs:5321` `HANDOFF_GAP_RING_LOSS` | handoff ring subject | PORTED (`records::skip::HANDOFF_GAP_RING_LOSS`) |
| `src/run.rs:5322` `HANDOFF_GAP_KERNEL_EVIDENCE` | handoff kernel subject | PORTED (`records::skip::HANDOFF_GAP_KERNEL_EVIDENCE`) |
| `src/run.rs:5284` `HANDOFF_STEP_PAUSE_ARM` | handoff pause step | PORTED (`records::skip::HANDOFF_STEP_PAUSE_ARM`) |
| `src/run.rs:5285` `HANDOFF_STEP_EXEC` | handoff exec step | PORTED (`records::skip::HANDOFF_STEP_EXEC`) |
| `src/run.rs:5286` `HANDOFF_STEP_POST_RELEASE` | handoff release step | PORTED (`records::skip::HANDOFF_STEP_POST_RELEASE`) |
| `src/discovery/identity.rs:490` `PREARM_UNAVAILABLE_PREFIX` | prearm prefix | PORTED (`records::deferral::PREARM_UNAVAILABLE_PREFIX`) |
| `src/discovery/identity.rs:495` `is_prearm_unavailable_reason` | prearm family test | PORTED (`records::deferral::is_prearm_unavailable_reason`) |
| `src/discovery/identity.rs:509` `learned_pin_stage` | prearm stage map | PORTED (`records::deferral::prearm_stage`) |
| `src/run/handoff.rs:946` `HANDOFF_REASON_STEP_PROFILE` | seal step profile | PORTED (`records::skip::HANDOFF_REASON_STEP_PROFILE`) |
| `src/run/handoff.rs:948` `HANDOFF_REASON_STEP_TRACE` | seal step trace | PORTED (`records::skip::HANDOFF_REASON_STEP_TRACE`) |
| `src/run/handoff.rs:950` `HANDOFF_REASON_IDENTITY` | seal identity | PORTED (`records::skip::HANDOFF_REASON_IDENTITY`) |
| `src/run/handoff.rs:953` `HANDOFF_REASON_TAIL_RETIRE` | seal tail retire | PORTED (`records::skip::HANDOFF_REASON_TAIL_RETIRE`) |
| `src/run/handoff.rs:956` `HANDOFF_REASON_TAIL_CANCELLED` | seal tail cancelled | PORTED (`records::skip::HANDOFF_REASON_TAIL_CANCELLED`) |
| `src/run/handoff.rs:961` `HANDOFF_REASON_TAIL_DEADLINE` | seal tail deadline | PORTED (`records::skip::HANDOFF_REASON_TAIL_DEADLINE`) |
| `src/run/handoff.rs:964` `HANDOFF_REASON_TAIL_DRAIN` | seal tail drain | PORTED (`records::skip::HANDOFF_REASON_TAIL_DRAIN`) |
| `src/run/handoff.rs:967` `HANDOFF_REASON_EVENTS_DRAIN` | seal events drain | PORTED (`records::skip::HANDOFF_REASON_EVENTS_DRAIN`) |
| `src/run/handoff.rs:970` `HANDOFF_REASON_EVENTS_OPEN` | seal events open | PORTED (`records::skip::HANDOFF_REASON_EVENTS_OPEN`) |
| `src/run/handoff.rs:973` `HANDOFF_REASON_COUNTER` | seal counter | PORTED (`records::skip::HANDOFF_REASON_COUNTER`) |
| `src/run/handoff.rs:976` `HANDOFF_REASON_RING_LOSS` | seal ring loss | PORTED (`records::skip::HANDOFF_REASON_RING_LOSS`) |
| `src/run/handoff.rs:979` `HANDOFF_REASON_KERNEL` | seal kernel | PORTED (`records::skip::HANDOFF_REASON_KERNEL`) |
| `src/run/handoff.rs:985` `HANDOFF_GAP_PROVIDER_IDENTITY` | handoff identity subject | PORTED (`records::skip::HANDOFF_GAP_PROVIDER_IDENTITY`) |
| `src/run/handoff.rs:987` `HANDOFF_GAP_ORIGINAL_ROOT_TAIL` | handoff tail subject | PORTED (`records::skip::HANDOFF_GAP_ORIGINAL_ROOT_TAIL`) |
| `src/run/handoff.rs:989` `HANDOFF_GAP_EVENTS_DRAIN` | handoff events subject | PORTED (`records::skip::HANDOFF_GAP_EVENTS_DRAIN`) |
| `src/run/handoff.rs:991` `HANDOFF_GAP_COUNTER_COLLECTION` | handoff counter subject | PORTED (`records::skip::HANDOFF_GAP_COUNTER_COLLECTION`) |
| `src/run/handoff.rs:993` `HANDOFF_GAP_RING_LOSS` | handoff ring subject | PORTED (`records::skip::HANDOFF_GAP_RING_LOSS`) |
| `src/run/handoff.rs:995` `HANDOFF_GAP_KERNEL_EVIDENCE` | handoff kernel subject | PORTED (`records::skip::HANDOFF_GAP_KERNEL_EVIDENCE`) |
| `src/run/handoff.rs:935` `HANDOFF_STEP_PAUSE_ARM` | handoff pause step | PORTED (`records::skip::HANDOFF_STEP_PAUSE_ARM`) |
| `src/run/handoff.rs:937` `HANDOFF_STEP_EXEC` | handoff exec step | PORTED (`records::skip::HANDOFF_STEP_EXEC`) |
| `src/run/handoff.rs:939` `HANDOFF_STEP_POST_RELEASE` | handoff release step | PORTED (`records::skip::HANDOFF_STEP_POST_RELEASE`) |
| `src/discovery/engine.rs:1765` `WORK_INTERVAL_GAP_SUBJECT` | interval subject | PORTED (`records::deferral::WORK_INTERVAL_GAP_SUBJECT`) |
| `src/discovery/engine.rs:1766` `WORK_INTERVAL_GAP_REASON` | interval sentence | PORTED (`records::deferral::WORK_INTERVAL_GAP_REASON`) |
| `src/discovery/engine.rs:1716` `WORK_INTERVAL_GAP_SUBJECT` | interval subject | PORTED (`records::deferral::WORK_INTERVAL_GAP_SUBJECT`) |
| `src/discovery/engine.rs:1717` `WORK_INTERVAL_GAP_REASON` | interval sentence | PORTED (`records::deferral::WORK_INTERVAL_GAP_REASON`) |
| `src/discovery/caller_registry/module_records.rs:249` `CoverageNote` | staged note | PORTED (`records::coverage::CoverageNoteKind`) |
| `src/discovery/caller_registry.rs:126` `UnknownReason` | unknown reasons | PORTED (`records::coverage::CoverageKind`) |
| `src/discovery/caller_registry.rs:176` `UnknownReason::code` | machine code | PORTED (`records::coverage::CoverageKind::code`) |
| `src/discovery/caller_registry.rs:196` `UnknownReason::detail` | reason detail | PORTED (`records::coverage::CoverageKind::detail`) |
| `src/discovery/caller_registry.rs:206` `UnknownReason::text` | human wording | PORTED (`records::coverage::CoverageKind::text`) |
| `src/discovery/caller_registry/module_records.rs:212` `UseCoverage` | edge coverage | PORTED (`records::coverage::UseCoverageKind`) |
| `src/discovery/caller_registry/module_records.rs:232` `UseCoverage::state` | state label | PORTED (`records::coverage::UseCoverageKind::state`) |
| `src/discovery/caller_registry/module_records.rs:241` `UseCoverage::is_witnessed` | witnessed test | PORTED (`records::coverage::UseCoverageKind::is_witnessed`) |
