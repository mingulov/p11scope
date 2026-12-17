<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Provider scan implementation plan for v0.8.2

> Execute in dependency order after design review. For Superpowers execution
> use `superpowers:executing-plans` one task at a time. Checkboxes track
> implementation work. This document proposes no change to the running product.

**Goal** — Recover complete provider tables and interfaces across eligible
readable memory while accounting for every copy and every incomplete read.

**Architecture** — The ELF crate describes the held file. A single scanner
in the manifest crate decodes one admitted view. The observer retains
identity, I/O grants, scheduling and presentation. Native AArch64 supplies
the same LP64 decoder input as x86-64.

**Tech stack** — Rust 1.99.1, host edition 2024, Linux, `object`, `pkcs11-module`,
the shared Linux crates, Aya, Rust eBPF and the existing native C programs.

**Spec** — Read the [provider scan design](../specs/2026-12-17-v082-provider-scan-design.md)
alongside this plan. The four decisions, eligibility table, failure table
and baseline test counts are acceptance criteria.

## Global constraints

- Keep [v1](../../privacy/allowlist-v1.md) byte-identical and preserve
  [v2](../../privacy/allowlist-v2.md), [v3](../../privacy/allowlist-v3.md),
  the [profile schema](../../schema/observed-profile-v3.md), helper
  isolation, device domains and held-file checks.
- No new crate, capture field, production switch, per-event allocation
  or hot-path dispatch. Shared crates stay free of provider semantics.
  Respect each file's SPDX and the separate BPF workspace.
- No increase in any cap, size row, stride, timeout or constant. Use the
  active limits, including reduced test windows. One grant owner. Renew
  at existing pass boundaries. Keep new production files below the
  1,000-line row threshold. Remove or extract before adding to capped
  files. `src/discovery/scan_pass.rs` already occupies its 4,001-line row.
- Each numbered task is independently reviewable. Add the named
  tests first. Show the failing assertion or a negative control at the
  actual decision. Keep passing fixtures and checks intact. Any conflicting
  contract needs a ruling before changing it. Keep ordinary tests
  unignored. Register privileged-only tests in their curated lane.
  Never filter away failures or claim a zero-match selector.
- Before each change inventory callers, mirrors, constructors, source
  guards and downstream decisions at its actual base. After each change
  remove each new guard in turn, including each bound, and require the
  named test to fail for its stated reason. Record sites, selectors,
  killed/total and surviving cases. Restore and rerun. Commit only the
  task's tested paths. Do not mix mechanical moves with behavior changes.

## Review focus

1. An ordinary data LOAD gains X on only the middle page. Its table, a
   later interface and the independently split name have different rules.
2. A second alias covers only the middle of a range and cannot be read.
   A complete primary still owes a gap.
3. An otherwise cheap provider follows a heavily fragmented file. Credit
   spent rebuilding indexes or replaying overlap must not starve it.
4. An unchanged mapping gains a second table or loses an exact-standard
   link. A forced fresh scan must withdraw stale evidence.
5. A stopped unhinted getter and an unrelated verified absence have
   similar text. Neither a misleading path nor the other row can erase
   the stopped scan's loss.

---

## Order and file ownership

Round 1 provided the [eight ordinary oracles](../../../src/discovery/scan/tests/data_windows.rs)
and a private getter diagnostic. Round 2 is this design. The existing
crate-step lane IDs below retain their original numbers. Their first
integration checkpoint belongs to v0.8.2.

| Order | Work and single writer | Boundary for this plan |
| --- | --- | --- |
| A and X | Recheck the integrated A1 credit, A2 procfs, A3 heldfile, A5 uprobe-multi, A6 device identity, T1, X5 cgroup and X6 credit API. Re-anchor A4 ELF to the bounded readers. T2/T3 and S1 handle rename, layering, hot files and engine ownership. Repoint X1 file identity to A6 before re-review. X2–X4 are process, mount and executable/authority work beside the app. | `scopekit-credit::Stride` exists. B2 below switches callers. The ELF beside build predates the ranged reader. Do not replay an old parser over the current one. No production dependency on an unjoined X implementation. |
| J1 then T4 | Integrator joins the accepted A set and rechecks every replay, manifest, edge, caller list and test. T4 owns the test-file size class. | Reconcile what already shipped once. No parallel writer to root manifests, lockfiles, architecture tables or reader inventories. |
| B batch | B1 uprobe-multi, B2 stride, B3 ELF, B4 heldfile, B5a maps and acquisition, B5b process/status, B6 host environment. | B3 owns the generic portion of `crates/manifest/src/{elf*,loader_view,ranged*}.rs`. B5a owns `maps.rs`, `scan/{acquire,witness}.rs` and the resume I/O guard. B5b owns its process readers and sibling guards. Record old behavior and prove each swap before adding regions. |
| I1 then C1–C3 then CK | Integrate B, re-record once, check shared-crate exceptions, device swap, reuse consumer and the neutral checkpoint. | Establish unchanged tests, goldens, BPF objects and performance on the accepted release base. Keep the red-oracle branch separate. Bring its commits and these documents forward onto CK after reviewing overlaps. Never merge an intentionally red default suite into the release line. |
| After CK | Rounds 3–7 build and activate the common scan. Round 8 ports the native boundary. Round 9 qualifies the assembled candidate. | Reserve the moved items against the second split. Serialize module-only, nesting and other writers of the scan, plan, attachment, BPF and CI files. Re-diff any mirror after an intervening change. |
| Later | J2 and Y1–Y4 join/swap identity and cgroup. M1b, caller repoint, engine state, records and W1–W5 follow their own checkpoints. | Hand over the adapter paths, moves, typed projections, credit sites and size rows. No wholesale identity, global record or credit conversion in this feature. |

Use the accepted v0.8.1 integration tree for the neutral work. The
reference for the feature tests is `796d42e28`. Re-establish the baseline
after the join. Record intentional x86 wrong-result corrections separately
from the ARM port and the neutral swaps, including any changed scan
charges, schedule or externally visible gap. Never use an ARM delta to
justify an unrelated x86 change.

### File map and verification commands

The generic scan facts should have one carrier. Reconcile the accepted
ELF crate's generic export facts with the bounded reader. Keep only the
PKCS#11 selection and decoding policy and any necessary compatibility
forwarder in the manifest crate. Do not retain two `RawScanElfFacts`
implementations.

The paths below are relative to the repository. In file lists `E/` means
`crates/shared/scopekit-elf/src/` after B3, `P/` means
`crates/manifest/src/provider_scan/`, `D/` means `src/discovery/` and
`S/` means `src/discovery/scan/`. Map the named functions through the
accepted moves at CK. If an owner moved, edit its single successor.
The function signatures below specify the proposed Rust boundary.
Lifetimes on borrowed slices are elided for readability.

Use [contributor verification](../../../CONTRIBUTING.md#verification)
and a private disk-backed `TMPDIR`. Run serially. Set `P11_LOCK` to
the workspace build lock and `SCAN_TARGET` to a separate relative target
directory per checkout and feature profile. Here are the common Bash
commands for **future implementation**.

```bash
set -euo pipefail
umask 022
export CARGO_BUILD_JOBS=2
: "${P11_LOCK:?}" "${TMPDIR:?}" "${SCAN_TARGET:?}"
scan_rust() {
  test "$(df -BG --output=avail / | tail -1 | tr -dc 0-9)" -ge 16
  timeout -k 30 2670 "$P11_LOCK" mise exec -- ./scripts/cargo.sh +1.99.1 "$@"
}
scan_unit() {
  local package=$1 name=$2
  shift 2
  scan_rust test --locked --target-dir "$SCAN_TARGET" -p "$package" --lib "$@" \
    -- "$name" --exact --nocapture --test-threads=1
}
scan_oracles() {
  scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope --lib \
    -- discovery::scan::tests::data_windows:: --nocapture --test-threads=1
}
scan_batch() {
  scan_rust fmt --all -- --check
  scan_rust check --locked --workspace --all-targets --target-dir "$SCAN_TARGET"
  scan_rust clippy --locked --workspace --all-targets --target-dir "$SCAN_TARGET" -- -D warnings
  git diff --check
}
```

For each unit below, run `scan_unit PACKAGE FULL_NAME` before and after.
Use `--features identify` as the third and fourth arguments for
`p11scope-manifest`. Require exactly one executed, no ignored. Under
each indicated prefix append the named leaf literally. Integration
targets use `scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope --test TARGET -- --test-threads=1`
with the actual named target. For a single integration test append the
full name and `--exact` after the harness separator. Require successful
execution of all selected positives and the expected refused twins.
Run `scan_batch` at each coherent boundary and recheck
`workspace_contracts` on committed files.

## Round 3 — Pin the baseline and expose generic ELF facts

### 3.1 — Separate the comparison from the correction

**Files** — Reuse `S/tests/{data_windows,resume_matrix,proof_meter}.rs`,
`tests/discovery_scan.rs`, `tests/workspace_contracts.rs` and the existing
diagnostic. No new behavior in this task.

- [ ] Run `scan_oracles` against the joined baseline with the two
  test commits. Require the precise five failures and three passes in
  the design, covering 1,370 and 74 cases. Save each distinct wrong
  result. A compile error or a different failure needs investigation.
- [ ] Run `scan_unit p11scope discovery::scan::tests::resume_matrix::resume_matrix_split_matches_roomy_and_discards_on_identity_change`
  and the `discovery_scan`, `workspace_contracts` and
  `manifest_pinning` targets. Also run `scan_unit p11scope` for the
  `discovery::scan::tests::` leaves
  `raw_metadata_preserves_a_real_elf_zero_fill_table_in_the_last_file_page`,
  `module_with_only_executable_mappings_keeps_its_no_table_row` and
  `replay_pass_publishes_the_extended_table_after_a_writable_tail_change`.
  Repeat those after activation. Compare with CK. Record baseline work,
  bytes, caller inventory and the default 2,112-slot x86 getter pairs.
- [ ] Resolve the replay request at
  `S/tests/resume_matrix.rs:1035–1045` before changing its semantics.
  Preserve the 68-slot prefix, changed-prefix and unconfirmed twins.
  `tests/discovery_scan.rs:144–169,286,533,648` also embeds a single
  non-X mapping assumption. Keep that independent oracle for its original
  inputs. Add a separate per-piece oracle for new layouts. Do not edit
  the original assertion if an existing fixture violates it.

### 3.2 — Classify loaded regions in the joined ELF crate

**Files** — Add `E/{regions,region_tests}.rs`. Modify `E/lib.rs`, the B3
owners of `loader_view.rs`, `elf_rawscan.rs`, `elf_tables.rs`,
`ranged.rs`, `ranged_walk.rs` and `elf_snapshot.rs`. Update
`crates/manifest/src/elf.rs` only at the facts adapter. Recheck
`crates/shared/scopekit-elf/{CALLERS.md,MIRRORS.toml}`.

**Interface** — `RegionBuild::begin(headers: Headers<'_>, file_len: u64,
page: PageSize) -> Result<RegionBuild, ElfError>`, followed by
`advance(&mut self, headers: Headers<'_>, work: &mut Credit<C>) -> RegionStep`.
`Headers` borrows validated section and program entries from either
reader. `PageSize` is checked host geometry. Begin checks only fixed
facts. Advance uses the joined credit API with clock `C` and borrows
headers under the same checked stamp on every call. Return a
yield with an owned position, a typed format failure or complete
`RegionFacts` with the partition, unresolved ranges and anchor exclusions.
Keep proof-byte accounting in the original per-open meter. Keep provider
vocabulary in the manifest adapter.

- [ ] Under `scopekit-elf` prefix `region_tests::` add
  `reader_forms_agree`, `claims_are_local_to_each_load` and
  `layout_rejects_wrap_and_page_aliases`. Use fixed expected spans for
  empty, sectionless, multi-load, short, poisoned and partially overlapping
  claims. Test each data header, zero fill, non-allocated sections,
  conflicting instructions, linker fill and the 4/16/64 KiB geometry
  matrix. Check exact file and virtual clipping, overlapping LOAD file
  intervals, a stop during ordering and every refusal.
- [ ] Run each leaf. Demonstrate that losing only one ranged non-LOAD
  claim changes the expected partition. A missing symbol alone gives no
  behavioral evidence.
- [ ] Implement the checked endpoint sweep and feed both parsers to it.
  Carry actual file length across retention fallback. Charge successful
  and failed proof arms once. Return facts only on the accepted bounded
  route. Retain the charged partial index under the file stamp and
  geometry when yielding. Never save borrowed input across passes.
  Keep the existing export, version and anchor decisions.
- [ ] Rerun the three leaves, the ELF crate's differential corpus and
  `hostile_inputs_elf`, `elf_table_caps`. Run
  `scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope-manifest --features identify --test elf --test scattered --test flood_consumers --test overcap --test hash_authority -- --test-threads=1`.
  Require parity outside the new facts, including error text and refusal
  accounting. Run the four `discovery::scan::tests::proof_meter::`
  leaves `scan_cache_err_arm_debits_refusal_hash_spend`,
  `scan_cache_snapshot_arm_debits_refusal_hash_spend`,
  `scan_cache_snapshot_arm_refuses_a_work_ceiling_charge` and
  `proof_charge_debits_both_legs_and_latches_a_refusal`. Commit the
  facts and tests.

## Round 4 — Project occurrences and issue bounded reads

### 4.1 — Own the ordered plan

**Files** — Add `crates/manifest/src/provider_scan.rs`,
`P/{pieces,copies,pieces_tests}.rs`. Wire `crates/manifest/src/lib.rs`
under `identify`. The integrator owns any necessary
`crates/manifest/Cargo.toml`, `Cargo.lock` and
`architecture/crates.toml` dependency rows. Check both workspaces.
Use the accepted ELF and procfs edges. The observer retains credit.

**Interface** — `Scan::begin(subject: Subject<'a>, facts: &'a RegionFacts,
target: Target, checkpoint: Option<Checkpoint>) -> Result<Scan<'a>, Refusal>`.
`Subject` borrows proven map entries, the full `MapIndex`, ordinal exports
and the identity token. Include the request kind and identity so only
an actual continuation can reuse a frontier. `Target` carries machine, layout and page size.
`Checkpoint` owns the bounded continuation. `next_piece(&mut self,
access: &mut impl Access) -> Result<Option<Piece>, Stop>` yields one
checked mapping slice. `Piece` carries its source translation and extent.

- [ ] Add `provider_scan::pieces_tests::copies_never_pay_for_each_other`,
  `projection_uses_address_order` and `exec_multiplicity_matches_reference`
  in the same module. Compare actual addresses and residual extents
  against an independent tiny interval model. Include middle-only
  unreadable aliases in both orders, reversed/disjoint file pieces,
  duplicate claims, pre-copy-up mismatch and touching endpoint ties.
- [ ] Demonstrate a false completion with the file-union-only mutant and
  a false join with a different provider using the same displayed path.
- [ ] Implement the two checks from the design. Keep a cursor over
  normalized intervals, one file-coverage sweep and an address-ordered
  iterator. Expose a separate `LoadCount` cursor with
  `advance(&mut self, group: &[&MapEntry], work: &mut impl Spend)
  -> CountStep` for the executable multiplicity decision. `Spend` is
  just the work-admission portion of `Access`. Both the scanner and
  attribution call this one implementation. Retain paid sort progress.
  Preserve the minimum of one only on a completed count. Compare with
  the old count before switching.
- [ ] Run the three leaves with `scan_unit p11scope-manifest` and
  `--features identify`. Run `scan_unit p11scope discovery::scan::tests::double_load_detector_fires_only_on_duplicate_executable_coverage`.
  Run `scan_unit p11scope discovery::scan::tests::same_file_load_count_counts_distinct_executable_instances`.
  Run `scan_rust check --locked --target-dir "$SCAN_TARGET" -p p11scope-manifest --no-default-features`
  and `scan_rust check --locked --target-dir "$SCAN_TARGET" -p p11scope-discover`.
  Check the helper has no observer dependency. Commit the projection.

### 4.2 — Make a read require admission

**Files** — Add `P/{window,window_tests}.rs`, extend
`crates/manifest/src/provider_scan.rs`. Keep the scripted reader here.
The real adapter lands in round 6.

**Interface** — `Access::read(&mut self, request: ReadRequest<'_>,
dst: &mut [u8]) -> Result<usize, ReadFault>` consumes one approved
request. Private construction limits it to a purpose, proven slice and
remaining allowance. The adapter obtains and consumes a fresh
`IoPermit` immediately before the single underlying call, including any
retry. The `Spend::spend(&mut self, work: Work) -> Result<(), Stop>`
part of `Access` reserves each paid step.
`window(&mut self, at: Address, need: Need,
access: &mut impl Access) -> Window<'_>` distinguishes ready, genuine end
and a typed interruption. The reusable scratch is at most `READ_CHUNK`.

- [ ] Add `provider_scan::window_tests::partition_matches_unsplit`,
  `absolute_lattice_and_anchor_lookback` and `each_read_needs_a_permit`.
  Assert every byte cut, three pieces, no invented zero word, hard gap,
  unaligned start, checked last address, stop-before-call, zero read,
  short positive and error. The recorded request must never cross an
  unapproved byte. Use an independent expected read ledger.
- [ ] Run the three leaves against a buffer-local model and remove one
  permit or one margin as negative controls. Check the first divergence.
- [ ] Implement absolute alignment, a sliding buffer with both
  `104 * word_bytes` margins, and exact ownership of trigger starts.
  Bound read-ahead by paid work. Settle actual bytes even on error.
  Keep a hard end separate from a renewable interruption.
- [ ] Rerun all three leaves and the pieces tests. Require 840/420-byte
  maximum table extents, 24/12-byte triples, no duplicate bulk reads
  and no uncharged retry. Commit the bounded reader.

## Round 5 — Decode both record types in the manifest crate

**Files** — Add `P/{tables,interfaces,dependencies,decode_tests}.rs`.
Extract the structural parts of `S/decode.rs`, `S/cache.rs` and
`S/witness.rs`. Keep application scoring, transport and cardinality
policy behind adapters. Keep the existing observer path for differential
testing until the switch. No second permanent implementation.

**Interface** — `Scan::advance(&mut self, access: &mut impl Access) -> Step`
yields `More`, `Yield(Stop, Pending)` or `Done(Pending)`.
`Pending` owns rows, private causes, dependencies and the checkpoint.
`Access::admit(&mut self, item: Admission<'_>) -> Result<Repeat, Stop>`
keeps logical cardinality separate from per-occurrence work. A repeat
still pays decode and I/O charges.

- [ ] In `p11scope-manifest` under `provider_scan::decode_tests::` add
  `full_row_beats_boundary_prefix`, `anchor_and_header_have_distinct_owners`,
  `early_triple_survives_late_table`, `ordinal_index_matches_expansion`
  and `name_is_not_a_fourth_word`.
  Pin 67/68/92/104 slots, flags 0 and 1, all-null rejection, strict
  tail refutation, dependencies in another file, same-base extension,
  stronger overlap and returned order. Assert the exact flags and link
  when a non-X LOAD gains X only on the middle page. A split name is
  unreadable.
- [ ] Run each leaf with `--features identify`. Show the failures when
  a header is decided at a chunk edge, an anchor uses the header's file
  offset or a missing flags word is zero-filled.
- [ ] Implement the versioned and anchored candidate paths over
  `Window`. Compare the reverse lookup to the former address expansion
  for same-offset ordinals, same-name foreign objects, disjoint maps,
  different relocations, zero words and failed lookups. Keep the
  file-offset index once per stamp and the map index per view.
  Use checked slot resolutions, source-piece dependencies and one
  conflict order for fresh and resumed rows. Keep independent live-return and exact-width checks.
- [ ] Implement the triple sweep, checked name reads and final index
  remap. Re-read pending triple addresses under the same plan.
  Force pending-space denial and prove the charged final sweep recovers
  the early link without a second logical admission or repeated restart.
- [ ] Rerun the five leaves, then
  `scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope-manifest --features identify --lib -- provider_scan:: --test-threads=1`.
  Require all new tests to execute. Compare unchanged ordinary results
  and refused twins with the baseline. Commit the decoder and tests.

## Round 6 — Prove progress and closing before activation

### 6.1 — Resume within the existing grants

**Files** — Add `P/{checkpoint,progress_tests}.rs` and the thin
`S/provider_access.rs` adapter. Modify `D/scan.rs`,
`D/scan_pass.rs`, `S/{budget,acquire,cache}.rs`. Move the old cursor
payload and frontier mechanics out before extending the store. Keep
the pass owner and history policy in place.

**Interface** — `Checkpoint::retained_bytes(&self) -> Result<u64, Stop>`,
`Checkpoint::progress(&self) -> Progress` and
`Access::reserve(&mut self, bytes: u64) -> Result<(), Stop>`.
`Progress` names layout, phase, both first unpaid starts, reproof debt
and the committed substep. `ProviderAccess` borrows the open memory
reader, `CaptureWorkBudget` and the module operation counter.

- [ ] Add `provider_scan::progress_tests::every_cut_converges_or_names_the_limit`,
  `fragmented_first_subject_yields` and `retention_charges_every_field`.
  Cut before, on and after each allowance, including a stopped sort,
  an exactly sufficient grant, a fresh grant too small for one decision,
  a zero run, candidate slot, dependency, name, link, closed receipt and eviction.
  Include a no-progress grant and a following small subject.
- [ ] Run those leaves. Show a repeated initial sweep, an uncharged
  negative lookup and an omitted retained vector each fail independently.
- [ ] Implement the scanner checkpoint, retained reservation and
  comparable progress. Keep unfinished-first scheduling, completed-first
  eviction and the existing retirement paths. Make a probe that could
  not be admitted leave no claimed progress.
- [ ] Implement the adapter's work, permit and byte legs. Pre-debit
  planning and caller work. Check `allowed_io`, deadline and stop at
  the existing call owners. Settle bulk reads with `record_window_io`
  and exact replay/name reads with `record_io`. Charge each real call
  once. A per-object refusal leaves other objects runnable.
- [ ] Rerun the three leaves, the round 3 resume matrix and the existing
  `discovery::scan::tests::` leaves `resume_io_sites_admit_every_syscall`,
  `replay_read_is_one_metered_pread_per_debit`,
  `inventory_snapshot_read_charges_the_window_not_collection_work` and
  `record_decode_cursor_reclaims_dead_then_oldest_completed_never_live_unfinished`.
  Also run `inventory_decoder_retains_513_candidates_and_charges_repeats_across_windows`
  and `per_object_shortfall_refuses_reads_without_stopping_the_pass`
  under the same prefix. Require unchanged accounting on unaffected routes.
  Commit progress and adapter changes.

### 6.2 — Validate every source and dependency

**Files** — Add `P/{validation,validation_tests}.rs`. Use
`S/{bracket,cache,decode}.rs` at the adapter and the existing
`S/tests/{resume_matrix,proof_meter}.rs` as controls.

**Interface** — `Scan::close(pending: Pending, closing_view: ClosingView<'_>,
access: &mut impl Access) -> Validation`. `ClosingView` carries a second
map index, the exact subject proof and generation verdict.
`Validation` separates checked, unconfirmed and changed outcomes.
Only checked results may supply a complete receipt.

- [ ] Add `provider_scan::validation_tests::closing_checks_each_piece`,
  `forced_rescan_rejects_stale_completeness` and
  `replay_reproves_triple_and_target`. Change one interior mapping, only
  X, one target, a name or flags. Insert a second table with unchanged
  maps. Keep a clean copy. Cover positive and empty results, simultaneous
  stop and proved change, first held and subsequent unheld scans.
- [ ] Run each leaf. Demonstrate that checking only the first mapping,
  comparing just a digest or copying a cached interface fails. Pair
  the unchanged 68-slot prefix with a genuinely readable extension
  and a hole. Check requested ranges, returned bytes and row width
  separately, including refusal immediately before the next request.
- [ ] Replace the one-mapping `retain_tables` precondition with a
  paid span walk. Close over every inventory member, including additions,
  targets and name dependencies. Revalidate exact table extent, cached
  prefix, link and target before reuse. Honor the round 3 replay ruling.
- [ ] Exercise the complete/unvalidated branches of
  `discovery::scan::tests::resume_matrix::` using
  `readable_v32_prefix_with_unmapped_extension_replays_the_prefix`,
  `unreadable_tail_of_a_full_v32_row_keeps_the_cursor_unchanged`,
  `inconclusive_replay_reads_keep_the_carried_cursor` and
  `a_short_replay_read_charges_its_returned_bytes`. Rerun all validation
  leaves and `scan_batch`. Review the privacy, proof and budget boundary
  before activating. Commit validation separately.

## Round 7 — Activate on x86 and carry the verdict to every consumer

### 7.1 — Switch all scan paths together

**Files** — `D/{scan,scan_pass}.rs`, `S/{bracket,acquire,budget,cache,decode,witness,provider_access}.rs`,
`D/{identity,sweep_attribution}.rs`, new `S/tests/provider_coverage.rs`
and a new `tests/provider_scan_partitions.rs`. Keep the round 1 module
and existing fixture oracle. Update the split-source inventory and
corresponding caller tables in the same change.

**Interface** — Consume `Validation` through one observer conversion
`apply_scan(validation: Validation, module: &mut ScannedModule) -> ScanAssessment`.
`ScanAssessment` carries the private subject, typed losses, confirmation
and attempt/stop/finished decisions through reconciliation.

- [ ] Add `discovery::scan::tests::provider_coverage::all_routes_share_the_plan`
  and `discovery::scan::tests::provider_coverage::occurrence_read_ledger`. Compare direct, held, lower, cached,
  getter, hint and unhinted routes. Exercise the independent oracle in
  the `provider_scan_partitions` target against predeclared per-piece
  expected rows, including the mixed middle page and unreadable alias.
- [ ] Re-run `scan_oracles` before the switch. Match each baseline
  failure. Check the new tests observe real decoder inputs on both
  ordinary and executable data.
- [ ] Route fresh, partial, replay and negative scans through the new
  APIs. Replace the old per-mapping loops, duplicate multiplicity walk
  at `S/bracket.rs:1368` and `D/sweep_attribution.rs:995`, and the
  repeated data filter. Both multiplicity callers must refuse an
  inconclusive count. Keep thin compatibility functions only
  where existing callers or guards require them. Leave a single attempt
  producer and restore. Delete displaced production rules.
- [ ] Add `discovery::scan::tests::provider_coverage::map_growth_is_charged_once`.
  Increase mappings per subject with fixed eligible bytes, then eligible
  copies with fixed file bytes. Compare typed counts for opening and
  closing rows, projection work, calls, bytes, examined starts, retained
  state, scheduling and readiness of a following small provider. Remove
  one debit and reintroduce the per-export map walk as separate negatives.
  Require the design's bounds, no increase in caps and identical useful
  coverage at completion.
- [ ] Run `scan_oracles`. Require **8 passed, 0 failed, 0 ignored**
  and all 1,444 fixture cases. Run the three new leaves,
  `table_decode_attempted_has_a_single_producer` under the existing
  scan prefix, and the `discovery_scan`, `provider_scan_partitions`
  and `manifest_pinning` targets. Check no code/padding read and no
  false clean result. Commit the switch on the feature branch.

### 7.2 — Close the loss and authorization paths

**Files** — `D/engine/{scan_orch,initial_plan,views,owned_watch,refresh,carried,tick,loader}.rs`,
`D/inventory_coordinator/semantics.rs`, `src/plan/{build_lower,build_pieces}.rs`,
`src/inspect_system/{assemble,collect,inventory_cgroup}.rs`,
`src/run/{seal,launch_exec}.rs`, `src/render/verdict.rs`,
`src/records/{skip,catalogue}.rs`, `src/records/{CALLERS.md,MIRRORS.toml,caller_counts.tsv}`
and `architecture/gap-catalogue.json`. Add
`D/engine/provider_scan_tests.rs` under `D/engine.rs`. Update
`docs/{usage,known-limitations}.md` with the exact observable limits.

**Interface** — `ScanAssessment::merge(&mut self, incoming: &Self,
relation: Relation)` distinguishes same subject, live-only addition,
different view, replacement and retirement.
`ScanAssessment::losses(&self)` iterates typed, subject-bound causes.
Convert into the existing public vocabulary only after decisions.

- [ ] Add `discovery::engine::provider_scan_tests::suppression_cannot_finish_a_scan`,
  `independent_view_cannot_clear_loss` and `only_own_retry_retracts_absence`.
  Include a marker in a pathname, an unhinted getter, resource stop,
  misleading sibling text, metadata carry, same and changed layouts,
  disagreement then agreement, pure live growth and both merge orders.
  Assert that repeated causes fold by subject, distinct causes survive
  the same public redaction and exhausted history remains incomplete.
- [ ] Run those leaves. Remove one cause, grant from an agreeing sibling
  or reclassify by message text. Require three independent failures.
- [ ] Wire typed results into the initial, live, inventory, empty-plan,
  retry, backstop and render decisions. Retain the unchanged authority
  gates and public schema. Reconcile the beside records, caller inventory,
  gap catalogue and source readers. Preserve module-only bypass.
- [ ] Rerun the new leaves plus `discovery::engine::tests::` leaves
  `table_gap_backstop_names_unproven_unstopped_decodes`,
  `table_gap_backstop_skips_stopped_or_refused_decodes`,
  `owed_table_gap_retracts_only_its_own_absence_rows` and
  `live_union_preserves_finished_scan_without_new_static_table`.
  Run `artifact_contracts` selectors
  `documented_scan_operation_cap_matches_the_code` and
  `release_docs_keep_turnover_pause_scan_and_fold_truth`.
  Run `scan_batch` and the design's busy-host comparison. Commit
  the complete evidence route. Require independent x86 review before
  adopting the result as the port baseline.

## Round 8 — Selectively port the native ARM64 boundary

This is the option C port round. Compare the earlier work at
`5f5649b74` by function and license. Take the useful target leaves,
fixtures and contracts. Leave its second data sweep, completion flags,
old ELF reader and architecture-wide test exceptions behind. Use one
writer for shared build and BPF files. Keep this round on a feature
branch until all three tasks pass together.

### 8.1 — Target, loader and page geometry

**Files** — Add `src/target_abi.rs` with declaration in `src/lib.rs`,
test sibling `src/target_abi_tests.rs` declared as `target_abi::tests`. Update `build.rs`, the joined
ELF classification and loader-view owners, `crates/manifest/src/elf.rs`,
`crates/discover/src/isolation.rs`, `src/{process,doctor}.rs`,
`src/run/launch_exec.rs`, `D/engine/{loader,loader_arm}.rs`,
`D/{pause,elf_needed}.rs` and `S/cache.rs` where they select a target.
Test native admission and refusal in `crates/manifest/tests/elf.rs`,
`crates/discover/tests/{cli,fixture_provider}.rs` and
`tests/launcher_chain.rs`.

**Interface** — `admit_target(host: Machine, image: ImageAbi, page:
PageSize) -> Result<Target, AbiRefusal>`. The observer policy consumes
generic ELF facts. Only the validated layout and geometry reach
`Scan::begin`. A helper validates its own native ABI independently of
observer launch policy.

- [ ] Add `target_abi::tests::every_route_agrees_on_machine_and_class`
  and `target_abi::tests::page_is_independent_of_word_size`. Test x86
  LP64/ia32, ARM LP64, foreign, AArch32, wrong class and endianness.
  Reject before any target word read or child launch. Check all three native page
  sizes using a geometry input, including a layout plain only at 4 KiB.
- [ ] Run both via `scan_unit p11scope`. Prove the host-width-only and
  literal-4096 mutants fail. Preserve the x86 scripted model on ARM
  through an explicit fixture target. Exercise actual native ELF in a
  separate positive. No target override in production.
- [ ] Port target, process creation and loader register leaves. Route
  all admitted views to the same scan and pre-fork page query. Keep
  syscall filtering, helper confinement and refusal before execution.
- [ ] Re-run the new leaves, `scan_oracles`, `launcher_chain` and
  `scan_rust test --locked --target-dir "$SCAN_TARGET" -p p11scope-discover --test cli --test fixture_provider -- --test-threads=1`
  on each native build. Check the original x86 and ia32 gates. Commit
  the ABI boundary.

### 8.2 — Protect argument access and iterator identity

**Files** — Add `crates/ebpf-common/build.rs` for host target selection.
Update `build.rs`, `crates/ebpf-common/{Cargo.toml,src/lib.rs,src/object_flow.rs,src/object_wire.rs}`,
`crates/ebpf/{Cargo.toml,src/main.rs,src/image_bank_proof.rs}`,
`crates/ebpf/native/{vma_identity.c,vma_identity.h,vma_identity_harness.c}`,
`src/attach/identity_iter.rs`, `src/attach/identity_iter/{records,probe,loader}.rs`,
`src/attach/{instance,prearm_witness}.rs` and
`src/manifest_getter_privileged_tests.rs`. Test in new siblings
`crates/ebpf-common/src/argument_access_tests.rs` and
`src/attach/identity_iter/geometry_tests.rs` plus
`tests/{identity_iter_standalone,object_producer_activation,object_producer_owner_store,bpf_map_contracts}.rs`.
Keep both BPF crates on edition 2021. Preserve the separate lockfile contract.

**Interface** — Fixed per-target readers behind the common entry
decision. The dedicated index-7 reader is called only inside a permitted
result branch. `validate_arena_config(&IdentityConfig) -> Result<(),
ArenaConfigError>` and the reservation constructor must agree on every
active writer. No change in public map layout.

- [ ] Add `argument_access_tests::fetch_trace_matches_every_action`.
  Confirm the approved AArch64 argument locations against v3 before
  enabling any result path. Verify ordered calls and values on release
  and stub paths.
  Give each ordinal a distinct source. Require zero index-7 reads for
  generic, count-only, missing, invalid, query and P0 cases, one for
  each admitted result case, zero index 8/9 reads. Check stack and
  register layouts without sharing the production predicate.
- [ ] Add `attach::identity_iter::geometry_tests::every_writer_requires_its_reservation`.
  Check zero, short, oversized, unaligned, overflowing, wrong granule,
  wrong mapping and correct reservations. Keep the approved x86 shape.
  Verify native entry/return readiness with a missing-link negative and
  post-detach control for all eight getter selectors.
- [ ] Run the leaves in `p11scope-ebpf-common` and `p11scope`
  respectively. Move the read before the query decision and accept
  an oversized ARM reservation to demonstrate the two failures.
- [ ] Make the host test build and child BPF build agree on the target.
  Check the native x86 default, explicit ARM and a mismatched child
  configuration. Port fixed accessors and exact validated reservations, deriving
  ARM stride from two runtime pages. Route every config writer and
  calibration consumer through the same proof. Replace x86-only
  breakpoint assumptions in readiness and detach checks.
- [ ] Rerun both leaves, including the first with
  `--features stub-object-attributes` in a separate target. Run the four
  listed integration targets and `artifact_contracts` selectors
  `selection_transport_never_carries_name_bytes` and
  `live_discovery_bpf_classification_is_exact_and_output_only`.
  Compare generated x86 sections, relocations and maps under identical
  features. Check Detailed and Journal in FULL and P0. Review privacy,
  compiled paths and verifier results before activation. Commit only
  the proved changes.

### 8.3 — Native return proof and required CI

**Files** — Add `src/native_abi_privileged_tests.rs` with declaration
in `src/lib.rs`. Add the controlled native fixture
`tests/fixtures/abi-execution/named-results.c` beside the call ledger.
Update `src/{uretprobe_hazard,doctor}.rs`, `src/render/verdict.rs`,
`scripts/{qualify-return-probe-admission.py,build-task-storage-reader.sh,build-task-storage-canary.sh,verify-canaries.sh,measure-verifier-headroom.py,run-privileged-lib-tests.sh,privileged_verdict.py}`,
`scripts/native/verifier-stats-probe.c`,
`scripts/matrix/{verify-uretprobe-seccomp.sh,uretprobe-seccomp-harness.c}`,
`.github/workflows/{ci,privileged-tests,bpf-kernels}.yml`,
`tests/{ignored-tests,privileged-campaign}.json`,
`tests/python/{test_privileged_tests_workflow,test_privileged_verdict,test_task_storage_canary,test_bpf_kernels_contract}.py`
and `docs/{development,usage,known-limitations}.md`.

**Interface** — Native return mechanism and an observed return count
feed the hazard verdict. Keep the drain capability separate. CI compares
the expected target-specific program and cell sets against actual loads
and results.

- [ ] Add `uretprobe_hazard::tests::exit_zero_without_a_return_is_unproven`
  and a mechanism × status × confinement matrix. Test missing hooks,
  zero and matched returns, override advice and the ARM drain verdict.
  Plant a missing root, an omitted cell, a self-skip, a wrong-machine
  binary and a missing positive control in the workflow tests.
- [ ] Add three curated leaves under `native_abi_privileged_tests::`.
  `privileged_result_pointer_calls_and_refusals` must produce the four
  expected named result effects and refuse the query and opt-out twins
  on the controlled provider fixture. `privileged_native_return_proves_a_join`
  must pair the known call with the observed return and fail the control
  that removes the return. `privileged_aya_program_inventory_and_headroom`
  must check the actual load set and verifier budgets for this build.
  Use a fixture-owned independent ledger and the real named function
  signatures. Calling an ordinal in the existing 104-slot count fixture
  alone does not check the result arguments. Pin FULL effects and P0
  refusals separately. Apply the corresponding target expectations on
  both native architectures. Review and curate fixture and runner
  changes together with the tests.
- [ ] Demonstrate the exact selector and workflow negatives fail. Port
  the return proof, canary and verifier collection. Keep the x86
  syscall experiment specific to its ABI. Require the actual Aya load
  path, a live KEM positive and the matching negative. Register new
  privileged cases in the same commit with every affected inventory,
  floor and shard. Do not copy a blanket architecture exclusion.
- [ ] Require native Linux ARM CI on a runner with verified capacity.
  The [standard GitHub ARM label](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
  `ubuntu-24.04-arm` lists 14 GB of storage. That specification does
  not establish 15 GiB free for a workspace build. Check actual disk,
  native machine, BTF, permissions and available slots in advance.
  Select a larger or already approved dedicated runner when necessary.
  Missing prerequisites fail the affected gate. Keep x86 and ia32 jobs.
- [ ] Split native build and test from privileged checks within the
  concurrency limit. The first job must run format, check, clippy,
  the full ordinary ARM suite, both decoder widths in the model and a
  native default-link provider. The privileged job must match that SHA
  and feature profile, cover actual loads, the three new proofs, eight
  getter cases, identity, lifecycle, known calls and SoftHSM continuity.
  Require the separate P0 load and refusal controls. Compare actual
  cells to the expected inventory. Keep real deployment-kernel
  qualification separate.
- [ ] Run the new unit, `python3 -I scripts/run-python-suites.py --check`
  and `python3 -I scripts/run-python-suites.py test_privileged_tests_workflow.py test_privileged_verdict.py test_task_storage_canary.py test_bpf_kernels_contract.py`
  under the build lock. Require all four suites and the curated inventory
  check to pass. Commit the native proof and its CI gates together.

## Round 9 — Converge on one candidate

**Files** — Verify the assembled tree, the workflow files, qualification
inventories and operator documentation above. No new feature work.

- [ ] Run `scan_batch`, `scan_oracles`, affected crates and both
  normal and `getter-read-sites` diagnostic tests on the restored
  commit. For the diagnostic use a separate `SCAN_TARGET` and
  `scan_unit p11scope manifest_getter_failure_records::tests::strict_loss_keeps_read_sites_outside_the_unchanged_profile --features getter-read-sites`.
  Run the same leaf in the default build and
  `scan_unit p11scope-ebpf-common getter_reads::tests::read_site_cells_cover_each_getter_and_slot_exactly_once --features getter-read-sites`.
  Match v1 and v2 bytes to the baseline. Verify no changed
  budget, exception, unrelated golden, hidden omission or stale mirror.
- [ ] Repeat the quiet performance comparison on the integrated tree.
  Keep the v0.8.0 crate comparison and the independent feature comparison
  to CK. Apply the design's median and exact-rate gates. Size system scale
  through `plan::build_from_sources_for_policy` with `AdmissionPolicy::Inventory`.
  Compare identical selected processes and linked providers, cold
  and warm, under ordinary, split, duplicate, many-map and stopped
  conditions. Require charged progress or a precise refusal, bounded
  memory and unchanged success for an unrelated small provider.
- [ ] Require exact-revision CI for the whole workspace including every
  shared crate, all contracts and shards, curated privileged jobs,
  BPF kernel matrix and native ARM. Inspect per-cell results and
  per-program verifier budgets. Verify default and separate-link native
  providers, known calls, identity, live getter pairs, return, lifecycle,
  canaries, helper refusal/positive and drain status on real hosts.
  Keep the original strict getter failure open until explained and
  independently cleared.
- [ ] Run the full independent review line on the combined change.
  Recheck every affected neighbor after corrections. Record residual
  limits, tested kernel/page combinations and operator-visible deltas.
  Release only after the combined candidate passes. Hand the actual
  file and call-site inventory to later crate and split work.
