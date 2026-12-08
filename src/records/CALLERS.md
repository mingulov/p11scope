<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `records`

Base: `f4732eea4` (v0.7.3 line tip).
Lane: `v080-records-probe-speed`.

## Method

Machine-checked inventory in two artifacts. `src/records/callers.sh`
emits the pinned per-item use counts to stdout, one `item:count`
row per `MIRRORS.toml` row, sorted; `--sites-out` writes the live
`path:line:U:item` site list for the switch. `src/records/caller_counts.tsv`
(118 rows) must equal that output byte for byte
(`records::tests::caller_counts_are_exact`, run by the
records-inventory CI cell: a full probe takes about twenty minutes
through the shared build queue). Regenerate with
`muse/bin/p11-lock bash src/records/callers.sh --sites-out
/tmp/sites.tsv > src/records/caller_counts.tsv` (CI runs it
unwrapped) and review the counts diff: a new caller raises its
item, a lost one drops it. The site list is generated on demand,
never pinned; find the changed sites with `--sites-out` and diff.

The inventory is built by the compiler, not by heuristics
(`deprecated_probe.py`): a same-line `#[deprecated]` is prepended
to each mirrored declaration in one hardlinked scratch tree
(nothing is renamed, so every target compiles), one
`cargo check --message-format=json` runs per valid feature
config, and the `deprecated` diagnostics are collected. Each
diagnostic names its resolved item canonically with an exact
primary span, so uses attribute by resolution: aliased imports,
glob imports, method calls, enum variants, const patterns and
macro arguments all resolve precisely, while shadowed locals and
foreign same-named items stay silent. Field accesses are not
nominal uses and are excluded, as are rows inside an item's own
declaration/impl spans (self-uses are not callers). Counts
survive code moves (a move deletes here and adds there, net
zero). Anything else refuses loudly: stale markers, unparseable
messages, error-level output (a broken tree suppresses
warnings), and foreign spans.

Provably foreign same-named items stay absent: the
`instances::UnknownReason` twin, the private `RefusalKind` copy,
`DecodeVerdict::Skipped` variants, `CallerRegistry::gap_classes`,
`Promoter::state`, and every same-named foreign method call
(`status.code()` on process exits included: the receiver still
resolves, so no warning names it). The twin assertions inside
`caller_counts_are_exact` pin the production pair (exact-text
anchored, so moves never re-pin it) and the foreign silence.

## Counts semantics and limits

- A count is the number of compiled use sites (union over the
  valid feature configs, deduplicated by site). A use compiled
  only under one config still counts.
- Masking: a same-item lose+gain pair in one commit nets zero
  and passes silently. During the split that is exactly a code
  move (intended); a suspicious pair is caught by review (diff
  the `--sites-out` lists), by the behavioral differential
  tests, and at the latest when the old items are deleted (any
  remaining use fails to compile).
- Mentions rustc never checks produce no rows: platform-off
  cfg, doctests, doc links, uninvoked macros and uncompiled
  files (spikes, detached crates, the separate BPF workspace).
  The switch edits compiled code from the site list; prose and
  dead regions are handled by inspection.
- The marker column below is the insertion map: each row's
  `` `path:line` `` marker sits on the old item's declaration
  keyword line, and the backticked name is the mirrored item.
  The probe verifies every marker and refuses on a stale one;
  the fast `inventory_markers_declare_mirrored_items` test
  reports a moved declaration in seconds.

## Switch notes (wave 4B)

- Name collisions the probe already separates (no rows for the
  foreign side): `UnknownReason` is declared twice
  (`caller_registry.rs`, mirrored here, and `instances.rs`, a
  different enum about call instances); `RefusalKind` is
  declared twice (`plan.rs`, mirrored here, and the private
  copy at `inventory_attach_set.rs`, deleted at the switch);
  `DecodeVerdict::Skipped` arms are not `scan::Skipped` rows;
  `gap_classes` exists on both `Evidence` (mirrored here) and
  the caller registry (untouched).
- Uses through the new module's own vocabulary (`s::`,
  `d::`, `r::` aliases in `records::*`) resolve to the new,
  non-deprecated items and stay silent: they need no edit.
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
  site in the site list takes the kind. `render::SkippedOut`,
  `GapClass` and `GapClasses` are stable schema shapes and stay.
- Struct variants with private fields (`UseCoverage::Counted` and
  friends, `CoverageNote::Counted/Watched`) can only be built by the
  owner today; the switch lane extends the differential test to
  produced values (see `coverage.rs` module docs).

## Split workflow

Pure code moves need no regen: counts are unchanged by moves,
and the fast marker test stays green unless a move touches a
declaration line itself (update that marker). Let the counts
drift during the split only if a lane genuinely adds or drops
a use; the quick-tier CI cell runs only when `src/records/`
or a `MIRRORS.toml` changes, and the full tier (dev pushes,
PRs, nightly) re-pins at integration. Regenerate once at
merge and review the diff.

## Guards

Each guard refuses loudly (exit 2) instead of guessing:

| guard | what it proves |
|---|---|
| marker verification | every marker line declares its item (moves fail here, never silently un-instrumented) |
| same-line insertion | no line shifts (asserted per file), so spans need no remapping |
| src-only insertions | the manifest check stays vacuous (no deprecated items outside `src/`) |
| error-level refusal | the tree is clean, so no warning is suppressed (the check is its own precheck) |
| message attribution | every diagnostic names exactly a mirrored item (methods by `Scope::method`, variants by enum; fields excluded) |
| foreign-span refusal | every row lands on a tracked in-tree file (broken pipe exits 1 by convention, defensive) |
| own-span exclusion | declaration/impl self-uses are not callers (brace-matched; nested twins/impls refuse) |
| reverse-dependency guard | every direct dependent is a checked member on a known-good edge in a featureless member, re-export-free (allowlist: detached, workspace-inherited, optional, target-gated, featured, required-features, and re-export shapes refuse) |
| twin-declaration refusal | each declaration pattern matches exactly once per file (a cfg-gated twin would stay un-instrumented) |
| allow-lint refusal | no `allow`/`expect` of `deprecated`/`warnings` in compiled code (comments/strings blanked first) and no `[lints]` silencing in built manifests |
| inherited-flags refusal | no `-A`/`--allow`/`--cap-lints` in `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS` |

## Compile-coverage sites

Each feature config is a site: the packages it compiles, and
the test that fails if coverage narrows. The check plan is
derived from the guard's checked set every run
(`p11scope` plus every reverse dependent), never hardcoded.

| site | packages compiled | killing test |
|---|---|---|
| default | `p11scope` (all targets, default features) + every checked reverse dependent (`-p <pkg> --all-targets`, default resolve) | `inventory_counts_reverse_dependent_uses` (a use in the consumer counts; dropping the consumer from the plan yields 0 rows) |
| stub | `p11scope` with true no-default polarity (`-p`, so reverse-dependency edges cannot pull defaults back in; a workspace-wide stub would lose the `21243`/`21304` `not(wide)` rows) | the committed counts (those rows vanish if polarity breaks) |
| combo-root | `p11scope` with the three diagnostic features (dependents ride the default-resolve check: featureless, guarded, their p11scope APIs ungated) | same fixture test |
| guard: detached edge | a dependent outside the workspace refuses (`probe-detached-dependent`) | `inventory_reverse_dependent_guard_pins_shapes` (`detached` fixture; mutant M15 killed) |
| guard: workspace-inherited edge | `pkg.workspace = true` refuses (`probe-workspace-inherited-dependent`; metadata resolves inheritance away, so the manifest text is checked) | same test (`inherited` fixture; mutant M3 killed) |
| guard: optional edge | an optional edge to root refuses (`probe-optional-dependent`) | same test (`optional` fixture; mutant M1 killed) |
| guard: target-gated edge | a `target.cfg` edge refuses (`probe-target-gated-dependent`, even when the gate holds here) | same test (`target-gated` fixture; mutant M2 killed) |
| guard: renamed edge | a `package =` rename to root is discovered and covered, never silently missed | same test (`renamed` positive; mutant M19 killed) |
| guard: featured member | a `[features]` table or any optional edge refuses (`probe-featured-dependent`) | same test (`featured`, `optional-third-party` fixtures; mutants M4, M5 killed) |
| guard: required-features target | a dependent target with `required-features` refuses (`probe-required-features-target`) | same test (`required-features` fixture; mutant M6 killed) |
| guard: re-export | `pub use` of root items in any form (plain, leading `::`, continued lines, `extern crate`/`use` renames incl. cross-file, brace imports, indirect `crate`/`self`/`super` hops through root imports) refuses (`probe-root-reexport`); every compiled chain bottoms out at a refused bridge, so via-member chains cannot hide callers | same test (`reexport*` fixtures; mutants M7, M8, M16, M20, M21 killed) |
| guard: allow-silenced lints | `allow`/`expect` of `deprecated`/`warnings` in compiled code, or `[lints]` silencing (direct or workspace-inherited) in a built manifest, refuses (`probe-allow-deprecated`/`probe-allow-warnings`) | same test (`allow-*`, `lints-*` fixtures + noise-negative; mutants M10, M18, M22 killed) |
| combo-manifest (retired) | `p11scope-manifest` has no dependency edge to the root, so it cannot name mirrored items; dependents are derived per run by the guard (a new edge lands in the checked set the run it appears) | same test (real-tree set pin has no manifest entry; the retired 8 s config compiled no root items) |
| guard: twin declaration | a second declaration of a mirrored item refuses (`probe-twin-declaration`) | `inventory_twin_declaration_refuses` (const + method twins; mutant M9 killed) |
| guard: inherited flags | lint-silencing `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS` refuse (`probe-inherited-lint-silence`), checked before any cargo spawn | `inventory_probe_rustflags_refuse_silence` (flag forms + wiring; mutants M11, M12 killed) |
| guard: message shapes | every `deprecated` message shape rustc emits attributes (struct/plain variants included) | `inventory_message_attribution_pins_shapes` (mutants M13, M14 killed) |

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
| `src/discovery/inventory_coordinator.rs:234` `DEFERRED_ATTACH_SUBJECT` | deferred subject | PORTED (`records::deferral::DEFERRED_ATTACH_SUBJECT`) |
| `src/discovery/inventory_coordinator.rs:240` `is_deferral_receipt_reason` | receipt test | PORTED (`records::deferral::is_deferral_receipt_reason`) |
| `src/discovery/inventory_coordinator.rs:248` `is_deferral_folded_reason` | folded test | PORTED (`records::deferral::is_deferral_folded_reason`) |
| `src/discovery/handle_table.rs:141` `DeferredReason` | wait-site class | PORTED (`records::deferral::DeferredReason`) |
| `src/discovery/identity.rs:490` `PREARM_UNAVAILABLE_PREFIX` | prearm prefix | PORTED (`records::deferral::PREARM_UNAVAILABLE_PREFIX`) |
| `src/discovery/identity.rs:495` `is_prearm_unavailable_reason` | prearm family test | PORTED (`records::deferral::is_prearm_unavailable_reason`) |
| `src/discovery/identity.rs:509` `learned_pin_stage` | prearm stage map | PORTED (`records::deferral::prearm_stage`) |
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
| `src/discovery/engine.rs:1765` `WORK_INTERVAL_GAP_SUBJECT` | interval subject | PORTED (`records::deferral::WORK_INTERVAL_GAP_SUBJECT`) |
| `src/discovery/engine.rs:1766` `WORK_INTERVAL_GAP_REASON` | interval sentence | PORTED (`records::deferral::WORK_INTERVAL_GAP_REASON`) |
| `src/discovery/caller_registry/module_records.rs:249` `CoverageNote` | staged note | PORTED (`records::coverage::CoverageNoteKind`) |
| `src/discovery/caller_registry.rs:126` `UnknownReason` | unknown reasons | PORTED (`records::coverage::CoverageKind`) |
| `src/discovery/caller_registry.rs:176` `UnknownReason::code` | machine code | PORTED (`records::coverage::CoverageKind::code`) |
| `src/discovery/caller_registry.rs:196` `UnknownReason::detail` | reason detail | PORTED (`records::coverage::CoverageKind::detail`) |
| `src/discovery/caller_registry.rs:206` `UnknownReason::text` | human wording | PORTED (`records::coverage::CoverageKind::text`) |
| `src/discovery/caller_registry/module_records.rs:212` `UseCoverage` | edge coverage | PORTED (`records::coverage::UseCoverageKind`) |
| `src/discovery/caller_registry/module_records.rs:232` `UseCoverage::state` | state label | PORTED (`records::coverage::UseCoverageKind::state`) |
| `src/discovery/caller_registry/module_records.rs:241` `UseCoverage::is_witnessed` | witnessed test | PORTED (`records::coverage::UseCoverageKind::is_witnessed`) |
