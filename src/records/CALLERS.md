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
| marker verification | every marker is the line the item's unique declaration match starts on, in comment/string-blanked text (moves fail here, never silently un-instrumented) |
| same-line insertion | no line shifts (asserted per file), so spans need no remapping |
| src-only insertions | the manifest check stays vacuous (no deprecated items outside `src/`) |
| error-level refusal | the tree is clean, so no warning is suppressed (the check is its own precheck); a check with no artifact or a nonzero exit refuses too |
| message attribution | every diagnostic names exactly a mirrored item (methods by `Scope::method`, variants by enum; fields excluded) |
| foreign-span refusal | every row lands on a tracked in-tree file (broken pipe exits 1 by convention, defensive) |
| own-span exclusion | declaration/impl self-uses are not callers (brace-matched; nested twins/impls refuse) |
| alias-bridge refusal | a use enclosed in a transparent `type`/`const`/`static` re-binding of a mirrored item refuses (its downstream uses are silent) |
| resolve-graph discovery | dependents come only from Cargo's resolve graph, transitively (every edge form covered by construction) |
| dependent allowlist | `DEPENDENTS.toml` must equal the transitive set and pin every member's whole edge set plus featurelessness (any change refuses; adding a pin is human review) |
| twin-declaration refusal | each declaration pattern matches exactly once per file (a cfg twin or commented-out declaration refuses) |
| allow-lint refusal | no `allow`/`expect` of `deprecated`/`warnings` in the checked packages' target source roots (comments/strings blanked first) and no `[lints]` silencing in built manifests |
| sanitised environment | probe cargo runs with a pass-through env, CLI-pinned empty build rustflags, and reachable `.cargo/config` rustflags refused |

## Compile-coverage sites

Each feature config is a site: the packages it compiles, and
the test that fails if coverage narrows. The check plan is
derived from the guard's checked set every run
(`p11scope` plus every reverse dependent), never hardcoded.

| site | packages compiled | killing test |
|---|---|---|
| default | `p11scope` (all targets, default features) + every checked reverse dependent (`-p <pkg> --all-targets`, default resolve) | `inventory_counts_reverse_dependent_uses` (a use in the consumer counts; dropping the consumer from the plan yields 0 rows) |
| stub | `p11scope` with true no-default polarity (`-p`, so reverse-dependency edges cannot pull defaults back in; a workspace-wide stub would lose the `21243`/`21304` `not(wide)` rows) | the committed counts (those rows vanish if polarity breaks) |
| combo-root | `p11scope` with the three diagnostic features (dependents ride the default-resolve check: allowlisted, human-reviewed) | same fixture test |
| resolve-graph discovery | transitive workspace members from `cargo metadata --all-features` (any edge form covered by construction) | `inventory_dependent_allowlist_pins` (`transitive`, `unlisted-renamed-workspace` fixtures; S1 killed) + `inventory_metadata_pins_all_features` (argv pin; S23 killed) |
| dependent allowlist | `DEPENDENTS.toml` must equal the transitive set exactly (unlisted/stale refuse) | allowlist test (S1, S2 killed) |
| guard: nonmember dependent (F1) | a reverse user outside the workspace members (excluded or outside path crate) refuses by name (`probe-nonmember-dependent`); only members compile | allowlist test (`nonmember-excluded` with an allow, `nonmember-outside`; S12 killed) |
| guard: dependent edge pin (F2) | every allowlist entry pins the member's whole metadata edge set (name, kind, target, optional, features, defaults, rename); any difference refuses (`probe-dependent-edge-changed`) | allowlist test (one fixture per pin key: kind/optional/target/defaults/features/rename/indirect-hop; S13, S29, S30, S31, S32 killed) |
| guard: dependent features (F2) | a `[features]` table, an optional dependency (implicit feature, direct or one hop out) or a `required-features` target in an allowlisted member refuses (`probe-dependent-featured`): the member compiles at default resolve | allowlist test (`features-table`, `optional-third-party`, `required-features`; S14, S15, S16 killed) |
| guard: check failure (F3) | a probe check that emits no `compiler-artifact` envelope, or exits nonzero without error output, refuses (`probe-check-failed`, stderr tail attached); error envelopes keep `probe-tree-not-clean` | `inventory_probe_check_failure_refuses` (dangling-path real-cargo case + stubbed empty/non-JSON/101/silent-nonzero/101-with-error; S17 killed) and `inventory_build_script_failure_refuses` (panicking dependent build.rs, exit 2; S18 killed) |
| lint-through-bridge proof | the lint fires at use sites through `pub use` and `pub extern crate` bridges (proven, no text scans), including glob re-export chains and macro-generated re-exports | `inventory_bridge_uses_count_through_reexports` (exact rows + count: `pub use`, `pub extern crate`, glob and macro-generated re-export all carry; the glob line itself is correctly silent; S10 killed) |
| sanitised env | probe cargo runs with a pass-through env (actually passed: `env=env` is pinned; wrappers dropped), `--config build.rustflags=[]`, and reachable `.cargo/config` rustflags refused, as is a wrapper-selecting config (`probe-config-rustc-wrapper`) | `inventory_probe_env_sanitised` (S5, S6, S7, S8, S11 killed; wrapper env + config cases, S22, S24 killed) |
| combo-manifest (retired) | `p11scope-manifest` has no dependency edge to the root, so it cannot name mirrored items; dependents derive per run from the resolve graph | allowlist test (real-tree set pin has no manifest entry; the retired 8 s config compiled no root items) |
| guard: twin declaration | a second (or commented-out) declaration of a mirrored item refuses (`probe-twin-declaration`); the marker must be the line the unique declaration match starts on in comment/string-blanked text (`probe-marker-stale`) | `inventory_twin_declaration_refuses` (const + method + commented + comment/string/raw-string markers; S9, S25 killed) |
| guard: alias bridge (D2) | a use enclosed in a transparent `type`/`const`/`static` re-binding of a mirrored item refuses (`probe-alias-bridge`): downstream uses of the alias emit no diagnostic; composite initializers still count | `inventory_alias_bridge_refuses` (type + const full-inventory exit-2; S19 killed), `inventory_alias_spans_match_syn` (locator agrees with syn; macro bodies python-only), consumer composite-const pin (S20 killed) |
| guard: allow-scan scope (D3) | the allow/`expect` scan covers each checked package's own target source roots plus the `#[path]`/`include!` closure — no directory exclusion, so nesting either way is handled | allowlist test (`nested-allow`, `path-include-allow`, clean-nested control; S21, S26 killed) |
| guard: allow-silenced lints | `allow`/`expect` of `deprecated`/`warnings` in compiled code, or `[lints]` silencing in a built manifest, refuses (`probe-allow-deprecated`/`probe-allow-warnings`) | allowlist test (`allow-*`, `lints-*` fixtures + noise-negative; S3, S4 killed) |
| guard: message shapes | every `deprecated` message shape rustc emits attributes (struct/plain variants included) | `inventory_message_attribution_pins_shapes` (M13, M14 killed — fix2 sweep, code unchanged) |

## Ported items

One row per `MIRRORS.toml` row. The marker sits on the old item's
declaration keyword line; the backticked name is the mirrored item.

| site | notes | disposition |
|---|---|---|
| `src/plan/refusal_kinds.rs:93` `RefusalKind` | plan refusal kind, 7 variants | PORTED (`records::refusal::RefusalKind`) |
| `src/plan/refusal_kinds.rs:15` `is_growth_omission` | growth omission prefix test | PORTED (`records::refusal::is_growth_omission`) |
| `src/plan/refusal_kinds.rs:22` `is_closure_array_refusal` | closure marker test | PORTED (`records::refusal::is_closure_array_refusal`) |
| `src/plan/refusal_kinds.rs:71` `is_closure_awaiting_publication` | unpublished closure test | PORTED (`records::refusal::is_closure_awaiting_publication`) |
| `src/plan/refusal_kinds.rs:81` `skip_is_found_provider` | found-provider test | PORTED (`records::refusal::skip_is_found_provider`) |
| `src/plan/refusal_kinds.rs:130` `is_capacity_lowering` | lowering head test | PORTED (`records::refusal::is_capacity_lowering`) |
| `src/plan/refusal_kinds.rs:140` `is_closure_array_prefix` | closure prefix test | PORTED (`records::refusal::is_closure_array_prefix`) |
| `src/plan/refusal_kinds.rs:150` `is_provider_prefix` | provider prefix test | PORTED (`records::refusal::is_provider_prefix`) |
| `src/plan/refusal_kinds.rs:159` `is_provider_partial` | provider partial test | PORTED (`records::refusal::is_provider_partial`) |
| `src/plan/refusal_kinds.rs:170` `is_partial_coverage` | partial coverage test | PORTED (`records::refusal::is_partial_coverage`) |
| `src/plan/refusal_kinds.rs:279` `growth_omitted_count` | omission count reader | PORTED (`records::refusal::growth_omitted_count`) |
| `src/plan/refusal_kinds.rs:291` `whole_refusal_needed_count` | whole demand reader | PORTED (`records::refusal::whole_refusal_needed_count`) |
| `src/plan/refusal_kinds.rs:305` `capacity_lowered_count` | lowered count reader | PORTED (`records::refusal::capacity_lowered_count`) |
| `src/plan/refusal_kinds.rs:35` `CLOSURE_ARRAY_NOTE_DETAILED` | detailed closure note | PORTED (`records::refusal::CLOSURE_ARRAY_NOTE_DETAILED`) |
| `src/plan/refusal_kinds.rs:42` `CLOSURE_ARRAY_NOTE_WHOLE` | whole closure note | PORTED (`records::refusal::CLOSURE_ARRAY_NOTE_WHOLE`) |
| `src/discovery/scan.rs:654` `Skipped` | untyped skip record, gains kind | PORTED (`records::skip::SkipKind`) |
| `src/discovery/scan/decode.rs:62` `REPLACED_PROVIDER_REASON` | replaced provider sentence | PORTED (`records::skip::REPLACED_PROVIDER_REASON`) |
| `src/discovery/scan/acquire.rs:30` `MAPS_CEILING_REASON` | maps byte ceiling | PORTED (`records::skip::MAPS_CEILING_REASON`) |
| `src/discovery/scan/acquire.rs:33` `MAPS_ENTRY_CEILING_REASON` | maps entry ceiling | PORTED (`records::skip::MAPS_ENTRY_CEILING_REASON`) |
| `src/discovery/scan/acquire.rs:36` `MOUNTINFO_CEILING_REASON` | mountinfo byte ceiling | PORTED (`records::skip::MOUNTINFO_CEILING_REASON`) |
| `src/discovery/scan/acquire.rs:39` `MOUNTINFO_ENTRY_CEILING_REASON` | mountinfo entry ceiling | PORTED (`records::skip::MOUNTINFO_ENTRY_CEILING_REASON`) |
| `src/discovery/scan/acquire.rs:45` `MOUNTINFO_RESUME_REASON` | parked read resumes | PORTED (`records::skip::MOUNTINFO_RESUME_REASON`) |
| `src/discovery/scan/acquire.rs:49` `MOUNTINFO_PARK_REFUSED_REASON` | parked read discarded | PORTED (`records::skip::MOUNTINFO_PARK_REFUSED_REASON`) |
| `src/discovery/scan/acquire.rs:54` `MOUNTINFO_GENERATION_CHANGED_REASON` | parked read restarts | PORTED (`records::skip::MOUNTINFO_GENERATION_CHANGED_REASON`) |
| `src/discovery/scan/budget.rs:56` `IO_CEILING_REASON` | attempted-I/O ceiling | PORTED (`records::skip::IO_CEILING_REASON`) |
| `src/discovery/scan/budget.rs:62` `PER_OBJECT_ALLOWANCE_REASON` | per-object allowance | PORTED (`records::skip::PER_OBJECT_ALLOWANCE_REASON`) |
| `src/discovery/scan/budget.rs:65` `WORK_CEILING_REASON` | work ceiling | PORTED (`records::skip::WORK_CEILING_REASON`) |
| `src/discovery/scan/budget.rs:68` `SCAN_DEADLINE_REASON` | scan deadline | PORTED (`records::skip::SCAN_DEADLINE_REASON`) |
| `src/discovery/scan/budget.rs:71` `SCAN_CLOCK_REASON` | clock failure | PORTED (`records::skip::SCAN_CLOCK_REASON`) |
| `src/discovery/scan/budget.rs:74` `TABLE_WINDOW_CEILING_REASON` | table window ceiling | PORTED (`records::skip::TABLE_WINDOW_CEILING_REASON`) |
| `src/discovery/scan/budget.rs:77` `INTERFACE_WINDOW_CEILING_REASON` | interface window ceiling | PORTED (`records::skip::INTERFACE_WINDOW_CEILING_REASON`) |
| `src/discovery/scan/budget.rs:80` `COLLECTION_STOP_REASON` | collection stop | PORTED (`records::skip::COLLECTION_STOP_REASON`) |
| `src/discovery/scan/decode.rs:33` `NO_TABLE_FOUND_MARKER` | no-table marker | PORTED (`records::skip::NO_TABLE_FOUND_MARKER`) |
| `src/discovery/scan/decode.rs:53` `HINT_NOT_MAPPED_REASON` | hint absent | PORTED (`records::skip::HINT_NOT_MAPPED_REASON`) |
| `src/discovery/scan/decode.rs:55` `NO_ABSOLUTE_PATHNAME_REASON` | maps pathname gap | PORTED (`records::skip::NO_ABSOLUTE_PATHNAME_REASON`) |
| `src/discovery/scan/bracket.rs:534` `INITIAL_MAPS_UNAVAILABLE_REASON` | initial bracket refusal | PORTED (`records::skip::INITIAL_MAPS_UNAVAILABLE_REASON`) |
| `src/discovery/scan/bracket.rs:531` `FINAL_MAPS_UNAVAILABLE_REASON` | final bracket refusal | PORTED (`records::skip::FINAL_MAPS_UNAVAILABLE_REASON`) |
| `src/discovery/scan/bracket.rs:537` `SCAN_GENERATION_CHANGED_REASON` | generation refusal | PORTED (`records::skip::SCAN_GENERATION_CHANGED_REASON`) |
| `src/discovery/scan/bracket.rs:542` `ScanStopKind` | stop kind, 4 variants | PORTED (`records::skip::ScanStopKind`) |
| `src/discovery/scan/bracket.rs:616` `scan_stop_kind` | stop provenance owner | PORTED (`records::skip::scan_stop_kind`) |
| `src/discovery/scan/bracket.rs:637` `is_work_ceiling_stop` | work-ceiling test | PORTED (`records::skip::is_work_ceiling_stop`) |
| `src/discovery/scan/budget.rs:1433` `is_capture_budget_stop_reason` | typed budget latch | PORTED (`records::skip::is_capture_budget_stop_reason`) |
| `src/discovery/scan/budget.rs:1421` `names_capture_budget_stop` | budget stop names | PORTED (`records::skip::names_capture_budget_stop`) |
| `src/discovery/scan/decode.rs:39` `no_table_found_reason` | no-table producer | PORTED (`records::skip::no_table_found_reason`) |
| `src/discovery/scan/bracket.rs:567` `mount_table_read_reason` | mount read producer | PORTED (`records::skip::mount_table_read_reason`) |
| `src/discovery/scan/bracket.rs:572` `parse_mount_table_read_reason` | mount read parser | PORTED (`records::skip::parse_mount_table_read_reason`) |
| `src/render/verdict.rs:447` `capture_skipped_out` | capture projection | PORTED (`records::skip::project_skip`) |
| `src/render/verdict.rs:51` `NULL_POINTER_REASON` | null entry reason | PORTED (`records::skip::NULL_POINTER_REASON`) |
| `src/render/discovery.rs:1224` `COVERAGE_RETIRED_SUBJECT` | retired coverage subject | PORTED (`records::skip::COVERAGE_RETIRED_SUBJECT`) |
| `src/render/discovery.rs:1225` `COVERAGE_RETIRED_REASON` | retired coverage reason | PORTED (`records::skip::COVERAGE_RETIRED_REASON`) |
| `src/render/verdict.rs:199` `RUN_TREE_SUBJECT` | run-tree subject | PORTED (`records::skip::RUN_TREE_SUBJECT`) |
| `src/render/verdict.rs:200` `RUN_TREE_SURVIVORS` | run-tree survivors | PORTED (`records::skip::RUN_TREE_SURVIVORS`) |
| `src/render/verdict.rs:201` `RUN_TREE_DEGRADED` | run-tree degraded | PORTED (`records::skip::RUN_TREE_DEGRADED`) |
| `src/render/verdict.rs:202` `RUN_TREE_MEMBERSHIP_UNKNOWN` | run-tree membership | PORTED (`records::skip::RUN_TREE_MEMBERSHIP_UNKNOWN`) |
| `src/render/verdict.rs:206` `PAUSE_SKIP_SUBJECT` | pause subject | PORTED (`records::skip::PAUSE_SKIP_SUBJECT`) |
| `src/render/verdict.rs:207` `PAUSE_ARM_FAILED_REASON` | pause arm failure | PORTED (`records::skip::PAUSE_ARM_FAILED_REASON`) |
| `src/render/verdict.rs:209` `PAUSE_RELEASE_UNPROVEN_REASON` | pause release unproven | PORTED (`records::skip::PAUSE_RELEASE_UNPROVEN_REASON`) |
| `src/render/verdict.rs:212` `MEMBER_STOP_SKIP_SUBJECT` | first-map stop subject | PORTED (`records::skip::MEMBER_STOP_SKIP_SUBJECT`) |
| `src/render/verdict.rs:213` `MEMBER_STOP_UNAVAILABLE_REASON` | first-map stop gap | PORTED (`records::skip::MEMBER_STOP_UNAVAILABLE_REASON`) |
| `src/render/verdict.rs:222` `LEARNED_SKIP_SUBJECT` | learned subject | PORTED (`records::skip::LEARNED_SKIP_SUBJECT`) |
| `src/render/verdict.rs:223` `LEARNED_FIRST_RUN_REASON` | learned first run | PORTED (`records::skip::LEARNED_FIRST_RUN_REASON`) |
| `src/render/verdict.rs:225` `LEARNED_OVERFLOW_REASON` | learned overflow | PORTED (`records::skip::LEARNED_OVERFLOW_REASON`) |
| `src/render/verdict.rs:227` `LEARNED_CAP_REASON` | learned file cap | PORTED (`records::skip::LEARNED_CAP_REASON`) |
| `src/render/verdict.rs:229` `LEARNED_TABLE_CAP_REASON` | learned table cap | PORTED (`records::skip::LEARNED_TABLE_CAP_REASON`) |
| `src/render/verdict.rs:230` `LEARNED_TABLE_UNBOUND_REASON` | learned unbound | PORTED (`records::skip::LEARNED_TABLE_UNBOUND_REASON`) |
| `src/render/verdict.rs:232` `LEARNED_UNAVAILABLE_REASON` | learned unavailable | PORTED (`records::skip::LEARNED_UNAVAILABLE_REASON`) |
| `src/render/verdict.rs:234` `LEARNED_REPLACED_DELETED_REASON` | learned replaced | PORTED (`records::skip::LEARNED_REPLACED_DELETED_REASON`) |
| `src/render/verdict.rs:236` `LEARNED_DISABLED_REASON` | learned disabled | PORTED (`records::skip::LEARNED_DISABLED_REASON`) |
| `src/render/verdict.rs:237` `LEARNED_MOUNT_NAMESPACE_REASON` | learned mount ns | PORTED (`records::skip::LEARNED_MOUNT_NAMESPACE_REASON`) |
| `src/render/verdict.rs:238` `LEARNED_UNMARKED_REASON` | learned unmarked | PORTED (`records::skip::LEARNED_UNMARKED_REASON`) |
| `src/render/verdict.rs:239` `LEARNED_UNJOINED_REASON` | learned unjoined | PORTED (`records::skip::LEARNED_UNJOINED_REASON`) |
| `src/render/verdict.rs:241` `LEARNED_NOTE_AMBIGUOUS_REASON` | learned ambiguous | PORTED (`records::skip::LEARNED_NOTE_AMBIGUOUS_REASON`) |
| `src/render/verdict.rs:243` `LEARNED_NOTE_UNPINNED_REASON` | learned unpinned | PORTED (`records::skip::LEARNED_NOTE_UNPINNED_REASON`) |
| `src/render/verdict.rs:260` `METRICS_SHORT_LIVED_SUBJECT` | metrics scope subject | PORTED (`records::skip::METRICS_SHORT_LIVED_SUBJECT`) |
| `src/render/verdict.rs:261` `METRICS_SHORT_LIVED_REASON` | metrics scope reason | PORTED (`records::skip::METRICS_SHORT_LIVED_REASON`) |
| `src/render/evidence_impl.rs:101` `Evidence::gap_classes` | verdict gate vocabulary | PORTED (`records::coverage::GAP_CAUSES`) |
| `src/render/verdict.rs:35` `VERDICT_CLEAN_PROVEN` | clean proven label | PORTED (`records::coverage::VERDICT_CLEAN_PROVEN`) |
| `src/render/verdict.rs:36` `VERDICT_CLEAN_BUT_UNPROVEN` | clean unproven label | PORTED (`records::coverage::VERDICT_CLEAN_BUT_UNPROVEN`) |
| `src/render/verdict.rs:37` `VERDICT_CONCRETE_GAP` | concrete gap label | PORTED (`records::coverage::VERDICT_CONCRETE_GAP`) |
| `src/render/verdict.rs:41` `VERDICT_ATTRIBUTION_ONLY` | attribution label | PORTED (`records::coverage::VERDICT_ATTRIBUTION_ONLY`) |
| `src/discovery/inventory_coordinator.rs:310` `DEFERRED_ATTACH_SUBJECT` | deferred subject | PORTED (`records::deferral::DEFERRED_ATTACH_SUBJECT`) |
| `src/discovery/inventory_coordinator.rs:316` `is_deferral_receipt_reason` | receipt test | PORTED (`records::deferral::is_deferral_receipt_reason`) |
| `src/discovery/inventory_coordinator.rs:324` `is_deferral_folded_reason` | folded test | PORTED (`records::deferral::is_deferral_folded_reason`) |
| `src/discovery/handle_table.rs:141` `DeferredReason` | wait-site class | PORTED (`records::deferral::DeferredReason`) |
| `src/discovery/identity/prearm_pin.rs:26` `PREARM_UNAVAILABLE_PREFIX` | prearm prefix | PORTED (`records::deferral::PREARM_UNAVAILABLE_PREFIX`) |
| `src/discovery/identity/prearm_pin.rs:31` `is_prearm_unavailable_reason` | prearm family test | PORTED (`records::deferral::is_prearm_unavailable_reason`) |
| `src/discovery/identity/prearm_pin.rs:45` `learned_pin_stage` | prearm stage map | PORTED (`records::deferral::prearm_stage`) |
| `src/run/handoff.rs:928` `HANDOFF_REASON_STEP_PROFILE` | seal step profile | PORTED (`records::skip::HANDOFF_REASON_STEP_PROFILE`) |
| `src/run/handoff.rs:930` `HANDOFF_REASON_STEP_TRACE` | seal step trace | PORTED (`records::skip::HANDOFF_REASON_STEP_TRACE`) |
| `src/run/handoff.rs:932` `HANDOFF_REASON_IDENTITY` | seal identity | PORTED (`records::skip::HANDOFF_REASON_IDENTITY`) |
| `src/run/handoff.rs:935` `HANDOFF_REASON_TAIL_RETIRE` | seal tail retire | PORTED (`records::skip::HANDOFF_REASON_TAIL_RETIRE`) |
| `src/run/handoff.rs:938` `HANDOFF_REASON_TAIL_CANCELLED` | seal tail cancelled | PORTED (`records::skip::HANDOFF_REASON_TAIL_CANCELLED`) |
| `src/run/handoff.rs:943` `HANDOFF_REASON_TAIL_DEADLINE` | seal tail deadline | PORTED (`records::skip::HANDOFF_REASON_TAIL_DEADLINE`) |
| `src/run/handoff.rs:946` `HANDOFF_REASON_TAIL_DRAIN` | seal tail drain | PORTED (`records::skip::HANDOFF_REASON_TAIL_DRAIN`) |
| `src/run/handoff.rs:949` `HANDOFF_REASON_EVENTS_DRAIN` | seal events drain | PORTED (`records::skip::HANDOFF_REASON_EVENTS_DRAIN`) |
| `src/run/handoff.rs:952` `HANDOFF_REASON_EVENTS_OPEN` | seal events open | PORTED (`records::skip::HANDOFF_REASON_EVENTS_OPEN`) |
| `src/run/handoff.rs:955` `HANDOFF_REASON_COUNTER` | seal counter | PORTED (`records::skip::HANDOFF_REASON_COUNTER`) |
| `src/run/handoff.rs:958` `HANDOFF_REASON_RING_LOSS` | seal ring loss | PORTED (`records::skip::HANDOFF_REASON_RING_LOSS`) |
| `src/run/handoff.rs:961` `HANDOFF_REASON_KERNEL` | seal kernel | PORTED (`records::skip::HANDOFF_REASON_KERNEL`) |
| `src/run/handoff.rs:967` `HANDOFF_GAP_PROVIDER_IDENTITY` | handoff identity subject | PORTED (`records::skip::HANDOFF_GAP_PROVIDER_IDENTITY`) |
| `src/run/handoff.rs:969` `HANDOFF_GAP_ORIGINAL_ROOT_TAIL` | handoff tail subject | PORTED (`records::skip::HANDOFF_GAP_ORIGINAL_ROOT_TAIL`) |
| `src/run/handoff.rs:971` `HANDOFF_GAP_EVENTS_DRAIN` | handoff events subject | PORTED (`records::skip::HANDOFF_GAP_EVENTS_DRAIN`) |
| `src/run/handoff.rs:973` `HANDOFF_GAP_COUNTER_COLLECTION` | handoff counter subject | PORTED (`records::skip::HANDOFF_GAP_COUNTER_COLLECTION`) |
| `src/run/handoff.rs:975` `HANDOFF_GAP_RING_LOSS` | handoff ring subject | PORTED (`records::skip::HANDOFF_GAP_RING_LOSS`) |
| `src/run/handoff.rs:977` `HANDOFF_GAP_KERNEL_EVIDENCE` | handoff kernel subject | PORTED (`records::skip::HANDOFF_GAP_KERNEL_EVIDENCE`) |
| `src/run/handoff.rs:917` `HANDOFF_STEP_PAUSE_ARM` | handoff pause step | PORTED (`records::skip::HANDOFF_STEP_PAUSE_ARM`) |
| `src/run/handoff.rs:919` `HANDOFF_STEP_EXEC` | handoff exec step | PORTED (`records::skip::HANDOFF_STEP_EXEC`) |
| `src/run/handoff.rs:921` `HANDOFF_STEP_POST_RELEASE` | handoff release step | PORTED (`records::skip::HANDOFF_STEP_POST_RELEASE`) |
| `src/discovery/engine.rs:1718` `WORK_INTERVAL_GAP_SUBJECT` | interval subject | PORTED (`records::deferral::WORK_INTERVAL_GAP_SUBJECT`) |
| `src/discovery/engine.rs:1719` `WORK_INTERVAL_GAP_REASON` | interval sentence | PORTED (`records::deferral::WORK_INTERVAL_GAP_REASON`) |
| `src/discovery/caller_registry/module_records.rs:249` `CoverageNote` | staged note | PORTED (`records::coverage::CoverageNoteKind`) |
| `src/discovery/caller_registry.rs:126` `UnknownReason` | unknown reasons | PORTED (`records::coverage::CoverageKind`) |
| `src/discovery/caller_registry.rs:176` `UnknownReason::code` | machine code | PORTED (`records::coverage::CoverageKind::code`) |
| `src/discovery/caller_registry.rs:196` `UnknownReason::detail` | reason detail | PORTED (`records::coverage::CoverageKind::detail`) |
| `src/discovery/caller_registry.rs:206` `UnknownReason::text` | human wording | PORTED (`records::coverage::CoverageKind::text`) |
| `src/discovery/caller_registry/module_records.rs:212` `UseCoverage` | edge coverage | PORTED (`records::coverage::UseCoverageKind`) |
| `src/discovery/caller_registry/module_records.rs:232` `UseCoverage::state` | state label | PORTED (`records::coverage::UseCoverageKind::state`) |
| `src/discovery/caller_registry/module_records.rs:241` `UseCoverage::is_witnessed` | witnessed test | PORTED (`records::coverage::UseCoverageKind::is_witnessed`) |
