<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Mutation table: every guard has a killing test

Each row maps a repeated guard or check site to the test that kills a
mutant there. Mutants marked EXECUTED were applied, run, observed to
fail exactly the predicted tests, and reverted (never committed); the
rest are mapped to their killing tests by construction. Batch runs
verify the failure set EXACTLY (no more, no fewer); attribution notes
record the mechanism.

## Executed mutants

### Batch L1 — debit mechanics (`credit.rs`, `stride.rs`)

All in one lib run; observed failures exactly the 12 predicted, all
other lib tests green.

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| M1: `try_unit` checks deadline before units | `credit.rs` gate order | `spent_unit_never_samples_the_clock` (Counting clock: spent gate must not sample) | KILLED (verdicts identical by conjunction; the sample count pins the order) |
| M7: `within_deadline` `<` → `<=` | `credit.rs` deadline strictness | `deadline_refuses_at_or_past_itself` | KILLED |
| M8: `unpaced()` builds `Units(0)` | `credit.rs` unbounded constructor | `unpaced_and_debt_never_refuse_no_matter_how_much_is_spent` | KILLED |
| M10: stride lap `&& stop()` → `\|\| stop()` | `stride.rs` lap gating | `unit_polls_the_stop_source_only_on_lap_boundaries`, `unit_reports_abort_only_on_a_lapped_stop` | KILLED |
| M11: `unit` counter `saturating_add` → `wrapping_add` | `stride.rs` saturation | `used_saturates_instead_of_wrapping` | KILLED |
| M12: `spend_within` `>=` → `>` | `stride.rs` bound | `spend_within_counts_up_to_its_budget_only` | KILLED |
| M-debit: `spent` counts down | `credit.rs` `debit()` | `try_unit_debits…`, `try_units_is_all_or_nothing`, `io_mints…`, `snapshot_copies…` + 7 `metered` spent assertions | KILLED (11 tests: every `spent()` reader) |
| M-spend: `spend_after` adds to remaining | `credit.rs` post-debit | `spend_after_saturates_and_never_refuses`, `unpaced…` (spent assertion) | KILLED |

### Batch L2a/L2c — stride value, scans, retains, walk (`metered.rs`, `stride.rs`)

L2a observed exactly the 10 predicted failures; L2c exactly the 4
predicted. Note: the stride mechanics tests are stride-relative by
design (they pin lap-only polling for any step); the value 64 is pinned
by `stride_is_the_one_64`, the D8 oracle-backed corpus, and the
`FOLD_PLAN_STRIDE == 64` oracle assert.

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| M9: `STRIDE` 64 → 63 | `stride.rs` step value | `stride_is_the_one_64` (+ D8 corpus on replay) | KILLED |
| M13: `scan` debits after the visit | `metered.rs` pre-debit position | `scan_yields_without_visiting_past_the_spent_unit`, `scan_reports_an_early_stop` | KILLED (3rd entry visited; stopping entry unpaid) |
| M14: `scan` reports `Completed` when spent | `metered.rs` yield outcome | `scan_yields_without_visiting_past_the_spent_unit` | KILLED |
| M15: BTree `retain` collects without debiting | `metered.rs` retain pass bound | `retain_btree_twin…`, `retain_btree_yields…` | KILLED (1 pass, not 4; broke credit completes) |
| M16: Vec `retain` loops without debiting | `metered.rs` retain pass bound | `retain_vec_twin…`, `retain_vec_append…` | KILLED |
| M17: BTreeSet `retain` collects without debiting | `metered.rs` retain pass bound | `retain_set_and_deque…` | KILLED |
| M18: VecDeque `retain` loops without debiting | `metered.rs` retain pass bound | `retain_set_and_deque…` | KILLED |
| M19: `walk` resumes `Included` | `metered.rs` cursor exclusion | `walk_resumes…`, `walk_stop…` | KILLED (revisit breaks exact-once) |
| M19b: `walk` never advances the cursor | `metered.rs` cursor advance | `walk_resumes…`, `walk_stop…` | KILLED (positions stuck) |

### Differential mutants — one run each, exact sets

| Mutant | Site | Killing tests (exact observed set) | Result |
|---|---|---|---|
| M2: `try_unit` refuses at 1 (`== 0` → `<= 1`) | `credit.rs` zero boundary | d1, d2, d3, d4, d6 (4th query), d11, d16, d20, d29 | KILLED (9/9; all `try_unit` users) |
| M3: `try_units` refuses exact fits (`>` → `>=`) | `credit.rs` all-or-nothing boundary | d1, d5, d6, d7, d12, d13, d14, d15 | KILLED (8/8; all exact-fit vectors) |
| M4: `try_units` skips the deadline check | `credit.rs` region gate | d5 | KILLED (only deadline-bearing `try_units` user) |
| M5: `spend_after` adds to remaining | `credit.rs` post-debit | d3 (charges), d10, d22 | KILLED (3/3 post-debit users) |
| M6: `available` is `\|\|` not `&&` | `credit.rs` gate conjunction | d3, d10, d22 | KILLED (3/3 `available` users) |
| M21: transcription wound (`LeafT` boundary) | `tests/support/harness.rs` | d1, via the `transcription drift` guard against the oracle-backed corpus | KILLED (proves oracle independence: `recorded v=1 r=0 s=1, live v=0 r=1 s=0`) |

### Structural mutants

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| M20: `IoPermit` derives `Clone` | `credit.rs` token linearity | `api_guards::credit_and_permit_have_no_clone_or_copy` | KILLED (only that guard fails) |
| M2b: `Metered` derives `Clone` | `metered.rs` no-copy rule | `api_guards::metered_has_no_clone` | KILLED (only that guard fails) |
| M2c: manual `Debug` drops its `len` field | `metered.rs` bounded diagnostics | `metered::tests::debug_is_bounded_and_never_formats_entries` | KILLED |
| M2c2: `Metered` derives `Debug` | `metered.rs` bounded diagnostics | compile-rejected (E0119 conflicting impls) | KILLED (stronger than a test) |

### Shift-volume mutants (fix round 2)

Index compaction charges one unit per visit plus two units per swap
(each swap relocates two entries); every move is pre-debited and
resumable, so no pass hides a whole-tail shift. Drops require
`MemoryOnly` (see the guard row below).

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| MV1: Vec `retain` moves without debiting | `metered.rs` move pre-debit | `retain_vec_twin…` (302 expected), `retain_vec_long_tail_twin…` (14994 expected) | KILLED (spent assertions fail) |
| MV2: VecDeque `retain` charges 1 per swap | `metered.rs` swap cost (2 relocations) | `retain_set_and_deque…` (138 expected) | KILLED |
| MV3: Vec `retain` drops its `MemoryOnly` bound | `metered.rs` drop-safety bound | `api_guards::retains_require_memory_only_values` | KILLED (only that guard fails) |

## Mapped (not executed): every remaining guard has its test

| Class / site | Killing test |
|---|---|
| `try_unit`/`try_units` all-or-nothing charging | D1 corpus (oracle-backed) + `try_units_is_all_or_nothing` |
| `io()` one-permit-per-unit + zero size | `io_mints_one_permit_per_unit` |
| `available` units-first sample order | `spent_unit_never_samples_the_clock` + D3/D5 sample rules |
| `within_deadline` window-only checks | D3 `W` ops, D4/D26/D22 vectors, `deadline_refuses…` |
| `spend_after` saturation past zero | `spend_after_saturates…`, D10 oversized vectors |
| `snapshot` divergence + unboundedness | `snapshot_copies_state_and_diverges_after` |
| `unpaced`/`debt` never-refuse incl. past-`u32::MAX` debits | `unpaced_and_debt_never_refuse…`, D17 corpus |
| deadline-on-unbounded rejection | `deadline_on_an_unbounded_credit_panics_in_debug` (debug) |
| `Exhausted` error reporting | `exhausted_reports_as_an_error` |
| `ManualClock` set/advance/clone | `manual_clock_*`, `manual_advance_accumulates` |
| `Stride::spend_within`/`unit`/`used` | D8/D9 corpora (oracle-backed) + stride unit tests |
| `test_hook` hold/fire/drop | hook unit tests + `unit_fires_the_visit_hook_every_unit` |
| `scan`/`scan_mut` charge-per-entry, stop, yield | scan unit tests (7) |
| `walk` resume/exclusion/completion | walk unit tests (2) + D15 fold twin shape |
| `retain` ×4: per-pass bound, exact-once, order, completion | twins + edge tests (7) |
| index-compaction move charging (visits + swaps) | long-tail + vec twins (exact debit totals), deque completion (exact total) |
| `retain` ×4 `MemoryOnly` bounds | `api_guards::retains_require_memory_only_values` |
| no `retain` on unordered tables | `api_guards::hash_tables_have_no_retain` |
| `clear_memory_only` drops plain tables | `clear_memory_only_drops_plain_memory_tables` |
| point ops forward free | `point_operations_are_free…`, `deque_point_operations…` |
| tokens construct/compare/debug | `tokens_are_plain_provenance_values` |
| transcription fidelity (every transcribed check) | oracle-backed corpus replay: any drift fails the D-test (mechanism proven by M21) |
| caller rows name files holding their items | `anchors::caller_anchors_name_files_holding_their_items` (via `check_anchors.py --check`); mis-anchor red proof in `anchors::caller_anchor_misanchors_are_caught` (`--self-test`) |
| probe seed stays verbatim vs the manifest | `anchors::caller_anchors_name_files_holding_their_items` (verbatim kind; any seed edit fails the token compare) |
| hash tables grow no `retain` | `api_guards::hash_tables_have_no_retain` |
| `Credit`/`Metered` `Debug` stays manual | `api_guards::debug_is_manual_and_bounded` + bounded unit test |

## License-header site table (repeated class)

Every tracked in-scope file (`.rs`/`.py`/`.md`, per
`tests/artifact_contracts.rs` `license_headers_cover_every_tracked_source_file`)
must start with its exact SPDX line. One wound anywhere in this class
fails both the artifact contract and the negative control below.

| File group (count) | Required first line | Covering tests |
|---|---|---|
| `src/*.rs` (7) | `//! SPDX-License-Identifier: GPL-3.0-or-later` | artifact `license_headers_cover_every_tracked_source_file` + `api_guards::spdx_headers_cover_every_crate_source_file` |
| `tests/*.rs`, `tests/support/*.rs` (8) | `//! SPDX-License-Identifier: GPL-3.0-or-later` | same two |
| `oracle/src/**/*.rs` (15) | `//! SPDX-License-Identifier: GPL-3.0-or-later` | same two (this class failed review round 1: `//! SCRATCH-ONLY` first lines; fixed) |
| `scripts/*.py` (1) | `# SPDX-License-Identifier: GPL-3.0-or-later` after the shebang | same two |
| `*.md`, `oracle/*.md` (5) | `<!-- SPDX-License-Identifier: GPL-3.0-or-later -->` | same two |
| `Cargo.toml` | `license = "GPL-3.0-or-later"` declaration (value, not header) | `license_legal_surface_matches_policy` pattern (manifest pinned at integration) |

Negative control executed: breaking one oracle shim header fails
`api_guards::spdx_headers_cover_every_crate_source_file`, which names
the file (verified during fix round 2; mutant reverted, never
committed).

## Twin tests (tables larger than one allowance)

- `retain_btree_twin_table_larger_than_allowance_finishes_over_passes`: 200 entries / 64-unit passes; asserts completion over 4 passes, every entry decided exactly once, 200 units debited, key order kept, cursor reset semantics.
- `retain_vec_twin_order_kept_over_passes`: 130 elements / 64-unit passes; asserts 5 passes, exact-once decisions, 302 debits (130 visits + 86 swaps × 2), kept order exactly preserved.
- `retain_vec_long_tail_twin_moves_are_charged_per_stride`: 5000 elements with a 4997-move tail / 64-unit passes; asserts exactly 14994 debited (5000 visits + 4997 swaps × 2), exact-once decisions, exact kept order, and passes within the principled [ceil(U/64), floor(U/63)+1] bounds. No pass hides a whole-tail shift.
- `retain_set_and_deque_complete_over_passes`: 70 elements / 64-unit passes over both remaining containers (exact debit totals: 70 and 138).
- Every twin loop carries a pass cap, so a no-progress mutant fails instead of hanging.
