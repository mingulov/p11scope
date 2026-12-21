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
(each swap relocates two entries), paid in unit steps across passes:
a pass with any positive credit either decides an element or pays
toward the owed move, so an owed move never starves a one-unit
credit. Every move is pre-debited and resumable, so no pass hides a
whole-tail shift. Drops require `MemoryOnly` (see the guard row
below).

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| MV1: Vec `retain` moves without debiting | `metered.rs` move pre-debit | `retain_vec_twin…` (302 expected), `retain_vec_long_tail_twin…` (14994 expected) | KILLED (spent assertions fail) |
| MV2: VecDeque `retain` charges 1 per swap | `metered.rs` swap cost (2 relocations) | `retain_set_and_deque…` (138 expected) | KILLED |
| MV3: Vec `retain` drops its `MemoryOnly` bound | `metered.rs` drop-safety bound | `api_guards::retains_require_memory_only_values` | KILLED (only that guard fails) |

### Checker mutants (fix round 1: anchor coverage + cite bounds)

Base `fccde2044`. Each mutant applied to the working tree, run
through its oracle below, observed to fail, and reverted (never
committed). Exact edits and outputs in "Executed edits (replayable)".

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| M-C1: bounds check `if False` | `check_cites.py` `check_lines` | cite self-test red set | KILLED (exit 1; loses `BAD.md:1`, `:2`, `:10`) |
| M-C2b: pairing failure → `pass` | `check_cites.py` pairing | cite self-test red set | KILLED (exit 1; loses `BAD.md:7`, `:9`) |
| M-C3b: orphan-cont failure → `pass` | `check_cites.py` cont anchor | cite self-test red set | KILLED (exit 1; loses `BAD.md:11`, `bad.rs:3`) |
| M-C4: short resolve takes first match | `check_cites.py` `resolve` | cite self-test red set | KILLED (exit 1; loses `BAD.md:4`) |
| M-C5: pairing window 40 → 400000 | `check_cites.py` `NEARBY_RADIUS` | cite self-test red set | KILLED (exit 1; loses `BAD.md:9`); the window was later removed (exact pairing, X-C8) |
| M-C6: continuation branch skipped | `check_cites.py` span loop | cite self-test + census | KILLED (exit 1; loses `:10`, `:11`, `bad.rs:3`; census 255/83 vs 408/143) |
| M-A1: missing-row loop `if False` | `check_anchors.py` `check_coverage` | `anchors::fixture_row_delete_is_red` | KILLED (checker exits 0 `4/5 hold`; test asserts red) |
| M-A2b: unknown-ref → `continue` | `check_anchors.py` `check_coverage` | `anchors::fixture_invented_row_is_red` | KILLED (checker exits 0 `5/5 hold`; test asserts red) |
| M-A3: empty-table trip `if False` | `check_anchors.py` `run_check` | `anchors::fixture_empty_table_is_red` | KILLED (5-line `missing-row` flood vs the single `empty-table` line; exact match fails) |
| M-A4: tally denominator `len(rows)` | `check_anchors.py` `run_check` | `anchors::fixture_*` tally assertions | KILLED (`4/4` vs `4/5` on the delete plant) |

### Checker mutants (exact cites: needle inventory)

The cite checker no longer accepts a number near its item: a prose
pair must name the cited line itself, and every cited number must hold
its needle from `cites.tsv` on that line. Each mutant below was applied
to a scratch copy of `scripts/check_cites.py`, run with `--self-test`,
observed to exit 1 with the named red-set change, and discarded. The
needle functions now live in `scripts/cite_needles.py`; X-C1, X-C2,
X-C3, X-C5, X-C6, X-C7, X-C10 and X-C11 were re-run there after the
move (all killed); X-C4 and X-C9 are superseded by N10 and N20 below.

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| X-C1: needle boundaries ignored | `needle_on` | cite self-test needle red set | KILLED (loses `NEEDLE.md:5`, the `Near` superstring) |
| X-C2: needle accepted within ±1 line | `needle_failures` | cite self-test needle red set | KILLED (loses `NEEDLE.md:2`, the shifted cite) |
| X-C3: continuations unchecked | `needle_failures` | cite self-test needle red set | KILLED (loses `NEEDLE.md:4`, the continuation at its base number) |
| X-C4: range checked at its end | `needle_failures` | cite self-test needle red set | KILLED (loses `NEEDLE.md:7`, gains `NEEDLE.md:6`) |
| X-C5: missing row passes | `needle_failures` | cite self-test needle red set | KILLED (loses `NEEDLE.md:8`) |
| X-C6: stale row passes | `needle_failures` | cite self-test needle red set | KILLED (loses `NEEDLE.md:99`) |
| X-C7: duplicate row passes | `needle_failures` | cite self-test needle red set | KILLED (loses `NEEDLE.md:9`) |
| X-C8: pairing window widened by one line | pairing block | cite self-test red set | KILLED (loses `BAD.md:20`, the name one line off) |
| X-C9: `--fix` tie takes the first hit | `relocate` | cite self-test `--fix` doc | KILLED (`FIX.md:4` moves to 25 instead of refusing) |
| X-C10: re-key ignores a respelled file | `rekey` | cite self-test re-key | KILLED (re-key accepts `src/other.rs`) |
| X-C11: weak needles load (rule removed; `match` for `fullmatch`; length test dropped; threshold 5 or 7) | `load_needles` | cite self-test weak needle | KILLED, all five (`_work` loads, `fn w(` or `helper` refused) |

### Checker mutants (cite needles: code lines, declarations, range ends)

Rules (`scripts/cite_needles.py`): a needle must sit in the code of its
line; a line that declares an item needs that item's declaration-shaped
needle; every range end has its own `hi` row, and its needle must sit on
the end line (the one shape for a closing brace is `}`, which passes
only when the brace returns the depth to the start line's level,
brace-matched from the start line and never below it); a `Sites:`
footer declaration cited on its row needs a declaration needle. Same
protocol: a scratch copy of both scripts, `--self-test`, exit 1 with
the named change, discarded. All 23 killed.

| Mutant | Site | Result |
|---|---|---|
| N1: comment lines count as code | `code_part` | KILLED (loses `NEEDLE.md:15`, `:26`) |
| N2: `//` tail kept as code | `code_part` | KILLED (loses `NEEDLE.md:17`) |
| N3: ` * ` block-comment line is code | `code_part` | KILLED (loses `NEEDLE.md:26`) |
| N4: footer `declares` never matches | `declares` | KILLED (footer control `NEEDLE.md:22` turns red) |
| N4b: `declaration_of` never matches | `declaration_of` | KILLED (loses `NEEDLE.md:16`, `:24`) |
| N5: `impl` lines not declarations | `declaration_of` | KILLED (loses `NEEDLE.md:24`) |
| N7: brace end always closes | `brace_close_ok` | KILLED (loses `NEEDLE.md:10`, `:11`, `:25`) |
| N8: brace depth may dip below the start | `brace_close_ok` | KILLED (loses `NEEDLE.md:25`) |
| N9: range ends not inventoried | `endpoints` | KILLED (loses `:10`, `:11`, `:14`, `:25`) |
| N10: range end judged at its start | `needle_failures` | KILLED (end reds move or vanish) |
| N11: `}` allowed as a start needle | `needle_verdict` | KILLED (`NEEDLE.md:20` changes reason) |
| N12: footer check off | `footer_failures` | KILLED (loses `NEEDLE.md:21`, `:28`) |
| N13: footer accepts any needle | `footer_failures` | KILLED (loses `:21`, `:28`) |
| N14: punctuation-only needle loads | `load_needles` | KILLED (load verdicts lose `N.md:4`) |
| N15: unknown end column loads | `load_needles` | KILLED (load verdicts lose row 9) |
| N16: empty needle loads | `load_needles` | KILLED (`N.md:11` becomes weak, not empty) |
| N17: missing inventory loads empty | `load_needles` | KILLED (missing-file check) |
| N18: column count `< 6` | `load_needles` | KILLED (the eight-column row raises on unpack; exit 1) |
| N19: `--fix` leaves a drifted end | `fix_docs` | KILLED (`FIX.md:6` stays `41-47`) |
| N20: `--fix` tie takes the first hit | `relocate` | KILLED (`FIX.md:4` moves to 25; `FIX.md:7` end moves) |
| N21: `--fix` declaration shape off | `declare_needles` | KILLED (no `fix-declared` for `FIX.md:8`) |
| N22: kind-less footer methods skipped | `footer_failures` | KILLED (loses `NEEDLE.md:28`) |
| N23: declaration line accepts any needle | `needle_verdict` | KILLED (loses `NEEDLE.md:16`, `:24`) |

Real-tree controls (each a one-line edit to the real docs or inventory,
`--check`, restored): the `DecodeCursorStore` continuation put back on
its rustdoc line `:685` is red (`cite-needle-off-line`); the
`reservations.rs:246-295` end cut to `:250` is red
(`cite-needle-brace-unclosed`); `Credit::slice` moved from `:46` to the
body line `:48` is red; `InfoRetryBudget::new` moved to another
`fn new` at `:414` is red; the `struct DecodeCursorStore` needle made
bare again is red twice (declaration and footer); the `notes.rs` range
end put back on the next function's header `:1244` is red. Known limit:
a `}` end that closes a smaller item at the start depth passes
(`:246-249`, the struct's own close, instead of the impl's `:295`).

### Checker mutants (fix round 2: fail-closed cites, shape, layout, refusal)

Base `263a58563`. Same executed-and-reverted protocol.

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| M2-A1: shape validation removed | `parse_spec` | anchor self-test shape batch | KILLED (0/3 caught; plants escape to file-missing floods) |
| M2-A2: stale-exemption raise `if False` | `validate_table_shape` | anchor self-test shape batch | KILLED (2/3; stale plant greens) |
| M2-B1: layout leg unwired | `run_check` | anchor self-test oracle batch | KILLED (8/9; wiring plant escapes to a file-missing flood) |
| M2-B2: table-minus-files leg emptied | `check_oracle_layout` | anchor self-test oracle batch | KILLED (8/9; missing-file plant greens) |
| M2-B2b: files-minus-table leg emptied | `check_oracle_layout` | anchor self-test oracle batch | KILLED (8/9; extra-file plant greens) |
| M2-C1: sweep call removed | `check_doc` | cite self-test red set | KILLED (exit 1; loses `:12`, `:14`, `:17`; gains stale `ok-bare`) |
| M2-C2a: span exemption `if False` | `check_doc` span loop | cite self-test | KILLED (exit 1; `GOOD.md:8` reds `cite-unresolved` + entry goes stale) |
| M2-C2b: staleness returns `[]` | `stale_allowlist_failures` | cite self-test red set | KILLED (exit 1; loses `allowlist:stale-entry.rs:1`) |
| M2-C3: full out-of-scope resolves | `resolve` full branch | cite self-test red set | KILLED (exit 1; loses `BAD.md:13`) |
| M2-C3b: short out-of-scope resolves | `resolve` short branch | cite self-test red set | KILLED (exit 1; loses `BAD.md:18`) |
| M2-C4: short ambiguous takes first | `resolve` short branch | cite self-test red set | KILLED (exit 1; loses `BAD.md:4`) |
| M2-C4b: full ambiguous takes first | `resolve` full branch | cite self-test red set | KILLED (exit 1; loses `BAD.md:19`) |
| M2-C5: `.rs`-less rule `elif False` | `check_doc` span loop | cite self-test red set | KILLED (exit 1; loses `BAD.md:15`) |
| M2-C6: bare-cont loop emptied | `check_doc` sweep | cite self-test red set | KILLED (exit 1; loses `BAD.md:17`) |
| M2-D1: build-dir globs removed | `find_tool_binary` | `anchors::tool_discovery_finds_build_dir_layout` | KILLED (exit 101; finds the ambient binary, not the fixture) |
| M2-D2: typed refusal removed | `run_check` | `anchors::tool_absence_refuses_typed` | KILLED (exit 101; 410 per-row `query-fail` lines instead of the single `tool` refusal) |

### Batch X6 — closed site lists, hook fires, no-alloc, model (this lane)

Base `e4b192f92`. Each mutant applied to the working tree, run through
one targeted test (`p11-lock mise exec -- ./scripts/cargo.sh +1.99.1
test --locked -p scopekit-credit --target-dir target/v081-x6-credit-api`
plus `--features test-hook` for the hook mutants, one `--lib`/`--test`
target and one `--exact` test each), observed to fail exactly that
test, and restored byte-identical (backup + `cmp`). 16 mutants, 16
killed, 0 survivors. M-X6c first survived on a misapplied edit (its
marker matched the `walk` signature above the retain, so it removed
the walk fire while running the retain test); the corrected marker was
verified on a scratch copy to remove the retain fire, re-run, and
killed.

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| M-X1: pinned post-debit count 4 → 5 | `sites.rs` count pin | `sites::tests::site_lists_pin_their_row_counts` (`left: 4, right: 5`) | KILLED (exit 101) |
| M-X2: fifth `PostDebitSite` variant | `sites.rs` closed enum | `check` fails E0004 (`MutantRow` not covered at the count match) | KILLED (exit 101; stronger than a test) |
| M-X2b: `#[non_exhaustive]` back on `PostDebitSite` | `sites.rs` closed enum | `api_guards::site_enums_are_closed` (`reopens a site enum`) | KILLED (exit 101) |
| M-X3: `scan` fire removed | `metered.rs` scan visit | `hook_counts_scan_visits_on_each_container` | KILLED (exit 101) |
| M-X4: `scan` fire moved before the debit | `metered.rs` fire order | `hook_fires_only_for_visited_entries_when_yielded` (`[1, 2, 3]` vs `[1, 2]`) | KILLED (exit 101) |
| M-X5: `walk` fire removed | `metered.rs` walk visit | `hook_counts_walk_visits_per_pass` | KILLED (exit 101) |
| M-X6: Vec `retain` fire removed | `metered.rs` vec visit | `hook_counts_vec_retain_visits` | KILLED (exit 101) |
| M-X6b: `scan_mut` fire removed | `metered.rs` scan_mut visit | `hook_counts_scan_mut_visits` | KILLED (exit 101) |
| M-X6c: BTree `retain` fire removed | `metered.rs` btree visit | `hook_counts_btree_retain_decisions` | KILLED (exit 101, on the corrected marker) |
| M-X6d: BTreeSet `retain` fire removed | `metered.rs` set visit | `hook_counts_set_retain_decisions` | KILLED (exit 101) |
| M-X6e: VecDeque `retain` fire removed | `metered.rs` deque visit | `hook_counts_deque_retain_visits` | KILLED (exit 101) |
| M-X7: `#[inline]` removed from `io` | `credit.rs` inline pin | `api_guards::hot_primitives_are_inline` | KILLED (exit 101) |
| M-X8: `Box::new` in `io` | `credit.rs` no-alloc | `no_alloc::hot_primitives_never_allocate` (20000 allocs in the window) | KILLED (exit 101) |
| M-X9: `Box::new` in `spend_after` | `credit.rs` no-alloc | `no_alloc::hot_primitives_never_allocate` | KILLED (exit 101) |
| M-X10: `spend_after` `saturating_sub` → `wrapping_sub` | `credit.rs` post-debit | `credit_matches_its_model_on_random_sequences` (wrapped `remaining`) | KILLED (exit 101) |
| M-X12: unbounded `remaining` sentinel → 0 | `credit.rs` readout | `unbounded_credits_never_refuse_random_spends` (`0` vs `u32::MAX`) | KILLED (exit 101) |

### Batch R1 — visit driver, strict guards, unit-step moves (fix round)

Base `019a9d0a6`. Same protocol as batch X6 (one targeted test per
mutant through `p11-lock`, `--exact` except the two hook-set runs,
byte-identical restore verified by `cmp`). 11 mutants, 11 killed, 0
survivors. The planted bypasses below ran as separate red
demonstrations with the same restore discipline.

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| M-RX1: fire removed from `Visits::one` | `metered.rs` visit choke | all 13 metered hook tests (`hook` filter: 13 failed, 3 non-metered passed) | KILLED (exit 101) |
| M-RX2: fire before debit in `Visits::one` | `metered.rs` fire order | exactly the 7 order tests (walk per-pass, scan/scan_mut yielded, 4 retain yielded; 9 passed) | KILLED (exit 101) |
| M-RX3: second fire added in `scan` | `metered.rs` single fire | `api_guards::metered_visits_go_through_the_paid_helper` (R2: 2 fires) | KILLED (exit 101) |
| M-RX4: `Paid::exhausted` always false | `metered.rs` yield report | `scan_yields_without_visiting_past_the_spent_unit` (Completed vs Yielded) | KILLED (exit 101) |
| M-RX5: `Paid::next` skips the debit | `metered.rs` paid iteration | `scan_visits_in_order_and_charges_one_per_entry` (spent 0 vs 3) | KILLED (exit 101) |
| M-X7 rerun: `#[inline]` removed from `io` | `credit.rs` inline pin | `api_guards::hot_primitives_are_inline` (strict attribute check) | KILLED (exit 101) |
| M-RX12: pinned debt count 6 → 7 | `sites.rs` count pin | `sites::tests::site_lists_pin_their_row_counts` (`left: 6, right: 7`) | KILLED (exit 101) |
| M-RX8: vec swap lands after 1 paid unit | `metered.rs` move price | `retain_vec_twin_order_kept_over_passes` (undercharged totals) | KILLED (exit 101) |
| M-RX8b: deque swap lands after 1 paid unit | `metered.rs` move price | `deque_retain_finishes_on_one_unit_credits` (6 passes vs 8) | KILLED (exit 101) |
| M-RX9: owed move forgotten on yield | `metered.rs` partial payment | `vec_retain_finishes_on_one_unit_credits` (spending starvation, cap trips) | KILLED (exit 101) |
| M-RX10: owed move never decremented | `metered.rs` partial payment | `vec_retain_finishes_on_one_unit_credits` (spending starvation, cap trips) | KILLED (exit 101) |

Planted red demonstrations (guard proves the bypass unwritable):

| Plant | Site | Guard rule | Result |
|---|---|---|---|
| P-R1: `scan_count_unmetered_planted` via `scan_iter` | new `Metered` method | R1 names the fn and the `.scan_iter(` line | RED (exit 101) |
| P-R1b: `planted_accessor` (no iteration) | new `Metered` method | R4 method-set mismatch | RED (exit 101) |
| P-R2: `count_index_loop_planted` via `for` + indexing | new `Metered` method | R3 loop without the driver | RED (exit 101) |
| P-R3: `#[inline]` only in a doc comment | `credit.rs` `io` | strict attribute check | RED (exit 101) |
| P-R3b control: `#[inline]` in docs AND present | `credit.rs` `io` | strict attribute check | GREEN (exit 0, no false positive) |

### Batch R2 — construction closure, choke pin, move silence (fix round)

Base `80f86159c`. The raw containers and the paid loops moved into the
private `src/metered/inner.rs` core; `Table` keeps no raw-iteration
method. Same protocol as batch R1 (one targeted command per mutant
through `p11-lock`, file restore from a backup copy afterwards). 5
mutants + 3 plants, all red, 0 survivors. The R1 spelling denylists
(`RAW_ITERS`, R1/R3/R4-outer) are gone: the compiler now refuses the
bypass, and the guard keeps only the choke (exact-once fire in
`Visits::one`) plus the inward function-set pin. The standing
compile-fail proofs are doc-tests on `Table` (E0599: no raw iteration
through the bound) and on `Metered` (E0616: the wrapper field is
private; E0603: the `inner` module is private to downstream crates),
then believed machine-checked via `compile_fail,EXXXX` annotations.
(Round 3 corrected the R2 labels, which wrongly said E0277/E0599;
round 4 showed rustdoc ignores the suffixes on stable, so the doc
proofs were true but unchecked, and enforcement moved to the JSON
harness with the doc-tests as illustrations only.)

| Mutant | Site | Killing test(s) | Result |
|---|---|---|---|
| M-R2-1: fire added to the Vec move payment | `metered/inner.rs` move silence | `metered::tests::hook_counts_vec_visits_not_moves` only (8 passed, 1 failed) | KILLED (exit 101) |
| M-R2-2: fire added to the VecDeque move payment | `metered/inner.rs` move silence | `metered::tests::hook_counts_deque_visits_not_moves` only (8 passed, 1 failed) | KILLED (exit 101) |
| M-R2-3: fire moved from `Visits::one` to `drive` | `metered/inner.rs` fire location | `api_guards::paid_visits_are_choked_in_the_trusted_core` (`[("drive", Free, 415)]`) | KILLED (exit 101) |
| M-R2-4: `r2_plant_extra` added to the core | `metered/inner.rs` fn-set pin | `api_guards::paid_visits_are_choked_in_the_trusted_core` (set mismatch) | KILLED (exit 101) |
| M-R2-5: second fire in `Visits::one` | `metered/inner.rs` exact-once | `api_guards::paid_visits_are_choked_in_the_trusted_core` (2 fires) | KILLED (exit 101) |

Planted red demonstrations (the bypass fails to compile):

| Plant | Site | Compiler rule | Result |
|---|---|---|---|
| P-R2-E0616: new method reads `self.inner.0` | new `Metered` method in `metered.rs` | E0616 (field `0` of `Inner` is private) | RED (`check` fails) |
| P-R2-E0603: new code names `inner::Visits` | new free item in `metered.rs` | E0603 (struct `Visits` is private) | RED (`check` fails) |
| P-R2-E0599: new method calls `table.scan_iter()` on `C: Table` | new `Metered` method in `metered.rs` | E0599 (no method `scan_iter` for `&C`) | RED (`check` fails) |

### Batch R3 — standing privacy proofs + widening demo (fix round)

Base `c5e947ef1`. Four standing in-crate probes (`src/metered/probe.rs`,
one cfg each) with the `tests/privacy_wall.rs` harness compiling the
crate per cfg and asserting the exact error code; each probe emits
exactly one error, no cascades. Three external doc proofs carried
`compile_fail,EXXXX` labels, believed machine-checked at the time
(round 4 showed they are ignored on stable; the codes were true but
unchecked). The break was
demonstrated in scratch commit `62e533bd1` (field → `pub(crate)`,
`Visits`/`drive` → `pub(crate)`, provided `Table::scan_iter`
regrown), then reverted; the log is `r3-scratch-privacy-wall.log`.
(Round 4 found rustdoc ignores the `,EXXXX` suffixes on stable, so
the doc labels were true but unchecked; code enforcement moved to
the JSON harness, and the doc-tests stay as illustrations only.)

| Probe / proof | Threat | Red signal | Result |
|---|---|---|---|
| probe_field (E0616) | `Inner.0` widened | COMPILED in scratch (empty stderr) | KILLED (exit 101) |
| probe_visits (E0603) | `Visits` widened | COMPILED in scratch (empty stderr) | KILLED (exit 101) |
| probe_drive (E0603) | `drive` widened | COMPILED in scratch (empty stderr) | KILLED (exit 101) |
| probe_table (E0599) | raw method regrown on `Table` | COMPILED in scratch (empty stderr) | KILLED (exit 101) |
| doc `Table` proof (`compile_fail,E0599`) | same, external view | compiled in scratch (doctest FAILED) | KILLED (exit 101) |

All four harness cases red at once (0 passed, 4 failed); the
post-revert rerun is green again (4 passed + 3 doc). 0 survivors.

### Batch R4 — JSON proof harness + red demos (fix round)

Base `074e4b440`. One harness (`tests/privacy_wall.rs`) for both
views: each of the 4 in-crate probes and 3 external snippets is
compiled with the pinned rustc under `--error-format=json`, and the
case asserts exactly one error with the exact code and primary span
(file plus covered text), cross-checked against the abort trailer's
count. The JSON reader is a std-only parser with golden unit tests.
Doc-tests keep plain `compile_fail` as illustrations: rustdoc ignores
the `,EXXXX` suffixes on stable (verified: `compile_fail,E0001` on
an E0599 failure stays green, `r4-f1-wrong-label-stays-green.log`).

| Demo | Break | Red signal | Result |
|---|---|---|---|
| D-R4-1: expected code E0616 → E0001 | wrong expectation | `code is Some("E0616"), want E0001` (+ span) | RED (exit 101) |
| D-R4-2: `Inner.0` → `pub(crate)` (scratch `3cbdec709`, reset) | widened visibility | `COMPILED`, exactly that case (11 passed, 1 failed) | RED (exit 101) |
| D-R4-3: second `.0` touch in the probe | cascaded error | `expected exactly one error, found 2` (both spans listed) | RED (exit 101) |

Post-demo rerun green (12 passed). 0 survivors.

### Batch R5 — exact spans, proof-oracle site table, full sweep (fix round)

Base `b8fb1cdf2`. Each of the 7 wall cases now asserts 14 fields:
failure status, exactly-one spanned error, codeless trailers, abort
count, code, primary-span existence, file suffix, 6 coordinates
(byte/line/column starts and ends), covered text. Sweep method: the
test binary was built with direct `rustc` (host cargo queues were
saturated) after proving equivalence — 15/15 green via both `cargo
test` and the direct binary; every mutant below was applied, run,
observed red, and reverted with a clean tree check.

| Mutant | Target | Red signal | Result |
|---|---|---|---|
| B1: EXPECT_FIELD code → E0001 | code clause | `code is Some("E0616"), want E0001` | KILLED |
| B2: EXPECT_FIELD file → nope.rs | file clause | `span file is ..., want suffix nope.rs` | KILLED |
| B3–B8: each EXPECT_FIELD coordinate +1 | the 6 coordinate clauses | `byte_start is 741, want 742` (etc., one per field) | KILLED ×6 |
| B9: EXPECT_FIELD text → "1" | text clause | `span covers "0", want "1"` | KILLED |
| B10: abort want ["1"] → ["2"] | abort clause (the R4 survivor) | all 7 red: `abort trailer must count exactly one error: ["1"]` | KILLED |
| B11: count want 1 → 2 | count clause | all 7 red: `expected exactly one error, found 1` | KILLED |
| B12: status check inverted | status clause | all 7 red: `COMPILED` | KILLED |
| B13: trailer `is_none` → `is_some` | trailer clause | all 7 red: `spanless error carries a code` | KILLED |
| B14: primary search negated | primary clause | 7 wall + 3 controls red (`no primary span`, or secondary selected) | KILLED |
| A1/A2/A3: widen field / `Visits` / `drive` | in-crate cases | `COMPILED`, exactly that case | KILLED ×3 |
| A4: provided `scan_iter` regrown | both table cases | both `COMPILED` | KILLED (2 cases) |
| A5: `pub mod metered` | ext-module case | `byte_start is 30, want 21` (span moves to `inner`) | KILLED |
| A6: `pub` on `Metered::inner` | ext-field case | `code is None, want E0616` (codeless type-privacy error) | KILLED |
| A7: duplicate `.0` touch | count, end to end | `expected exactly one error, found 2` (both spans listed) | KILLED |
| A8: one space before `.0` | byte coords, end to end | `byte_start is 742, want 741` | KILLED |
| A9: blank line above the probe | position, end to end | `byte_start is 742, want 741` (bytes shift too; lines isolated by the standing control) | KILLED |

Logs `r5-b1.log` … `r5-b14.log`, `r5-a1.log` … `r5-a9.log`.
Standing (committed, every CI run): the byte-shift and line-shift
`should_panic` controls plus their calibration test. End-to-end line
isolation is impossible — moving lines always shifts bytes too — so
the line control shifts lines alone on a canned diagnostic.

Proof-oracle site table: 7 cases × 14 fields = 98 cells. K = executed
kill on this cell (killer in brackets); Q = equivalent (same assert
code as the row's executed kill — only expected constants differ —
and the column has its own executed real break, listed below).

Cases: PF probe-field, PV probe-visits, PD probe-drive, PT
probe-table, ET ext-table, EF ext-field, EM ext-module.

| Field | PF | PV | PD | PT | ET | EF | EM |
|---|---|---|---|---|---|---|---|
| status | K(B12) | K(B12) | K(B12) | K(B12) | K(B12) | K(B12) | K(B12) |
| count | K(B11) | K(B11) | K(B11) | K(B11) | K(B11) | K(B11) | K(B11) |
| trailers | K(B13) | K(B13) | K(B13) | K(B13) | K(B13) | K(B13) | K(B13) |
| abort | K(B10) | K(B10) | K(B10) | K(B10) | K(B10) | K(B10) | K(B10) |
| code | K(B1) | Q | Q | Q | Q | K(A6) | Q |
| primary | K(B14) | K(B14) | K(B14) | K(B14) | K(B14) | K(B14) | K(B14) |
| file | K(B2) | Q | Q | Q | Q | Q | Q |
| byte_start | K(B3) | Q | Q | Q | Q | Q | K(A5) |
| byte_end | K(B4) | Q | Q | Q | Q | Q | Q |
| line_start | K(B5) | Q | Q | Q | Q | Q | Q |
| column_start | K(B6) | Q | Q | Q | Q | Q | Q |
| line_end | K(B7) | Q | Q | Q | Q | Q | Q |
| column_end | K(B8) | Q | Q | Q | Q | Q | Q |
| text | K(B9) | Q | Q | Q | Q | Q | Q |

Column real breaks (each case trips end to end): PF A1/A7/A8/A9, PV
A2, PD A3, PT A4, ET A4, EF A6, EM A5.

Accounting: 98 cells = 46 K + 52 Q, 0 survivors. Every Q shares its
row's assert function with an executed kill (the same comparison
code runs for all 7 cases; only the `Expected` constants differ),
and every Q column has an executed end-to-end break above. The R4
abort-trailer survivor is killed (B10); its role stays as
fail-closed shape-drift protection, with liveness now proven.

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
| move payments debit without firing | `hook_counts_vec_visits_not_moves`, `hook_counts_deque_visits_not_moves` (fires `[1, 2, 3]`, spent 7) |
| unmetered iteration unwritable, external view | `privacy_wall::external_*` (fresh-rlib snippets, exact code + span) |
| unmetered iteration unwritable, in-crate view | `privacy_wall::wall_*` (probe cfgs, exact code + span) — widening any probed visibility compiles the probe and goes red; a second error breaks the count |
| visit choke + core fn-set pin | `api_guards::paid_visits_are_choked_in_the_trusted_core` |
| `retain` ×4 `MemoryOnly` bounds | `api_guards::retains_require_memory_only_values` |
| no `retain` on unordered tables | `api_guards::hash_tables_have_no_retain` |
| `clear_memory_only` drops plain tables | `clear_memory_only_drops_plain_memory_tables` |
| point ops forward free | `point_operations_are_free…`, `deque_point_operations…` |
| tokens construct/compare/debug | `tokens_are_plain_provenance_values` |
| transcription fidelity (every transcribed check) | oracle-backed corpus replay: any drift fails the D-test (mechanism proven by M21) |
| caller rows name files holding their items | `anchors::caller_anchors_name_files_holding_their_items` (via `check_anchors.py --check`); mis-anchor red proof in `anchors::caller_anchor_misanchors_are_caught` (`--self-test`) |
| probe budget text lives only in `probe.rs` | `anchors::caller_anchors_name_files_holding_their_items` (def kind; the retired twin's re-export is pinned by the heldfile inventory `import` row plus the heldfile/manifest type-identity tests) |
| hash tables grow no `retain` | `api_guards::hash_tables_have_no_retain` |
| `Credit`/`Metered` `Debug` stays manual | `api_guards::debug_is_manual_and_bounded` + bounded unit test |

## Guarded-class site tables (checker classes)

Each repeated checker class names its per-site artifact (every site
enumerated, or a precisely named generated artifact plus its
generation rule), its guard, and the tests that kill wounds there.
Executed mutants for these classes live in the batches above.

| Class (sites) | Site table | Guard | Killing tests |
|---|---|---|---|
| anchor identity (407) | `anchors.tsv`: one row per site (kind, ref, file, item path + kind) | `check_anchors.py --check`: file + item-path + kind resolved through the syn item index; text needles boundary-matched in the enclosing body | `caller_anchors_name_files_holding_their_items` (407/407); `fixture_same_name_swap_is_red`, `fixture_superstring_match_is_red`, `fixture_drifted_tree_is_red`; self-test swap/twin/superstring/family/verbatim batches |
| anchor coverage (407 expected refs) | generated spec: CALLERS.md `Sites:` footers + §1.19 bullets + §7 footers + oracle README `Items` (`parse_spec`); the table must equal it exactly | `check_coverage` (unknown/dup/mismatch/missing all fail) + spec-size tally + `empty-table` trip | `caller_anchors_name_files_holding_their_items` (tally = spec = table); `fixture_row_delete_is_red`, `fixture_invented_row_is_red`, `fixture_empty_table_is_red`; coverage batch (drop/invent/dup/twin plants); `real_table_keeps_the_reclaim_row` |
| cite exactness (425 cites, 141 pairs, 592 cited numbers: 493 part starts + 99 range ends) | `cites.tsv`: one row per cited number (doc, doc line, file part, occurrence, part, `lo`/`hi` end, needle); `--dump-cites ROOT` lists every resolved cite | `--check` (`scripts/cite_needles.py`): unique scope resolution + bounds + exact ident pairing (the cited lines themselves) + every start and every range end holds its needle in the code of its line (comment and doc lines, and `//` tails, never count); a line that declares an item needs the declaration-shaped needle (`struct X`, `fn x`, `impl ... X`); a `}` end passes only on the brace returning to the start line's depth; a `Sites:` footer declaration cited on its row needs a declaration needle; bare needles under 6 characters and punctuation-only needles other than `}` are refused as weak; inventory closed both ways + fail-closed sweep (bare/paren/`.rs`-less red unless allowlisted); `--fix` re-keys, re-anchors starts and ends, and shapes declaration needles | `cites::prose_cites_name_live_lines` (census 425/141/0/592); `cites::cite_misanchors_are_caught` (self-test, 51 kills, 24 passes) |
| oracle layout (15 shims × 3 legs) | ORACLE.md shim paragraph (`Shim files (all scratch-only): …`) + README `File` column + `oracle/src/**/*.rs` (rule: `find oracle/src -name '*.rs'`) | `check_oracle_layout` inside `--check` (single `oracle` failure key) | anchor self-test oracle batch (missing/extra/list-stale/readme-stale/fileless-fixture/real-without-list/wiring/clean = 9) |
| table shape (7 CALLERS blocks + 1 README block; exemption: row 4.2) | contiguous `|`-leading line blocks (rule: raw pipe split, uniform width per block) | `validate_table_shape` inside `parse_spec` (reviewed `SHAPE_EXEMPTIONS`, stale exemptions fail) | anchor self-test shape batch (CALLERS garble, README garble, stale exemption = 3) |
| split-tool prerequisite (singleton) | discovery layouts: `P11SCOPE_SPLIT_TOOL_BIN`, `$CARGO_TARGET_DIR`, `target/` plain + `build-dir` (root and script checkout) | `find_tool_binary`; typed `split-tool-missing` refusal, never nested Cargo | `anchors::tool_discovery_finds_build_dir_layout` (fixture tree); `anchors::tool_absence_refuses_typed` (refusal wiring) |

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
| `scripts/*.py` (4) | `# SPDX-License-Identifier: GPL-3.0-or-later` after the shebang | same two |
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
- `vec_retain_finishes_on_one_unit_credits` + `deque_retain_finishes_on_one_unit_credits`: `[0, 1, 2, 3]` keeping odds on fresh one-unit credits; assert completion in exactly 8 passes, 8 units spent (4 visits plus 2 moves at 2 units), and kept order `[1, 3]`. Pins the minimum-credit progress contract.
- Every twin loop carries a pass cap, so a no-progress mutant fails instead of hanging.

## Executed edits (replayable)

Every checker mutant below is an exact old→new edit against its base
commit, with the oracle command (from the repo root) and the exact
observed result. All were applied, run, observed to fail, and
reverted (never committed).

Batch oracles call one self-test batch directly:

```
python3 -I -c "import sys; sys.path.insert(0, 'crates/shared/scopekit-credit/scripts'); import check_anchors as c; ..."
```

with `...` one of:

```
callers = open('crates/shared/scopekit-credit/CALLERS.md').read(); oracle = open('crates/shared/scopekit-credit/oracle/README.md').read(); print('shape:', c.check_shape_batch(callers, oracle, 'crates/shared/scopekit-credit/anchors.tsv'))
print('oracle:', c.check_oracle_batch('.', 'crates/shared/scopekit-credit'))
```

### Round 1 (base `fccde2044`)

M-C1 — bounds check disabled. File `scripts/check_cites.py`, in
`check_lines`. Replace `if lo < 1 or hi > total or lo > hi:` with
`if False:  # mutant M-C1: bounds never fail`. Oracle: `python3 -I
crates/shared/scopekit-credit/scripts/check_cites.py --self-test`.
Observed: exit 1; red set loses `BAD.md:1`, `BAD.md:2`, `BAD.md:10`.

M-C2b — pairing failure silenced. File `scripts/check_cites.py`, in
the pairing block. Replace `fail(no, f"{ident} @ {cite_span}",
"cite-ident-not-nearby")` with `pass  # mutant M-C2b: pairing never
fails`. Oracle: cite `--self-test`. Observed: exit 1; red set loses
`BAD.md:7`, `BAD.md:9`.

M-C3b — orphan-continuation failure silenced. File
`scripts/check_cites.py`, in the cont branch. Replace `fail(no,
span, "cite-continuation-without-anchor")` with `pass  # mutant
M-C3b: orphan conts pass`. Oracle: cite `--self-test`. Observed:
exit 1; red set loses `BAD.md:11`, `bad.rs:3`.

M-C4 — short resolve takes the first match. File
`scripts/check_cites.py`, in `resolve` (short branch). Replace
`return matches[0] if len(matches) == 1 else None` with `return
matches[0] if matches else None  # mutant M-C4: first match wins`.
Oracle: cite `--self-test`. Observed: exit 1; red set loses
`BAD.md:4` (the twin basename resolves).

M-C5 — pairing window covers everything. File
`scripts/check_cites.py`. Replace `NEARBY_RADIUS = 40` with
`NEARBY_RADIUS = 400000  # mutant M-C5: window covers everything`.
Oracle: cite `--self-test`. Observed: exit 1; red set loses
`BAD.md:9`.

M-C6 — continuation branch skipped. File `scripts/check_cites.py`,
in the span loop. Replace `elif CONT.fullmatch(span):` with `elif
False:  # mutant M-C6: conts skipped`. Oracles: cite `--self-test`
(exit 1; red set loses `BAD.md:10`, `BAD.md:11`, `bad.rs:3`) and
`python3 -I crates/shared/scopekit-credit/scripts/check_cites.py
--check .` (exit 0; `cites OK cites=255 pairs=83` instead of `cites
OK cites=408 pairs=143`, killing the census assertion).

M-A1 — missing-row loop disabled. File
`scripts/check_anchors.py`, in `check_coverage`. Replace `for ref in
want:` / `if ref not in table:` with `for ref in want:` / `if False:
# mutant M-A1: deletions pass`.
Oracle: `python3 -I crates/shared/scopekit-credit/scripts/check_anchors.py
--check <killing-root> <killing-root>/crates/shared/scopekit-credit/anchors-delete.tsv`.
Observed: exit 0, `anchors: 4/5 hold`, no fail lines (the Rust test
asserts failure plus `fail 7-a missing-row`, so it fails).

M-A2b — invented rows ignored. File `scripts/check_anchors.py`, in
`check_coverage`. Replace the `failures[ref] = "unknown-ref"` line
with `continue  # mutant M-A2b: inventions ignored`. Oracle: same
`--check` shape with `anchors-invent.tsv`. Observed: exit 0,
`anchors: 5/5 hold`, no fail lines.

M-A3 — empty-table trip disabled. File `scripts/check_anchors.py`,
in `run_check`. Replace `if not rows:` with `if False:  # mutant
M-A3: no vacuity trip`. Oracle: same `--check` shape with
`anchors-empty.tsv`. Observed: exit 1, `anchors: 0/5 hold`, one
`fail <ref> missing-row` per expected ref (5 lines) instead of the
single `fail table empty-table` line (exact match fails).

M-A4 — tally counts table rows. File `scripts/check_anchors.py`, in
`run_check`. Replace `return (holds, len(expected), failures)` with
`return (holds, len(rows), failures)  # mutant M-A4: table
denominator`. Oracle: same `--check` shape with
`anchors-delete.tsv`. Observed: exit 1, `anchors: 4/4 hold` + `fail
7-a missing-row` (the tally assertion `anchors: 4/5 hold` fails).

### Round 2 (base `263a58563`)

M2-A1 — shape validation removed. File `scripts/check_anchors.py`,
in `parse_spec`. Delete the two `validate_table_shape(…)` lines
(replaced with `pass  # mutant M2-A1: no shape validation`). Oracle:
shape batch. Observed: `batch shape: 3 plants, 0 caught with reason`
(each plant escapes to a file-missing flood, so the exact `{"spec":
shape}` match fails).

M2-A2 — stale-exemption raise disabled. File
`scripts/check_anchors.py`, in `validate_table_shape`. Replace `if
width == common:` with `if False:  # mutant M2-A2: stale exemptions
pass`. Oracle: shape batch. Observed: `batch shape: 3 plants, 2
caught with reason` (`MISSED shape plant (stale)`; the garble plants
still caught).

M2-B1 — layout leg unwired. File `scripts/check_anchors.py`, in
`run_check`. Delete the `layout = check_oracle_layout(…)` / `if
layout:` / `return … {"oracle": …}` lines (replaced with `pass  #
mutant M2-B1: layout unchecked`). Oracle: oracle batch. Observed:
`batch oracle: 9 plants, 8 caught with reason` (`MISSED oracle plant
(wiring)`, escaped to a file-missing flood).

M2-B2 — table-minus-files leg emptied. File
`scripts/check_anchors.py`, in `check_oracle_layout`. Replace `for
missing in sorted(table_set - file_set):` with `for missing in []:
# mutant M2-B2: file legs unchecked`. Oracle: oracle batch.
Observed: `batch oracle: 9 plants, 8 caught with reason` (`MISSED
oracle plant (missing-file): []`).

M2-B2b — files-minus-table leg emptied. File
`scripts/check_anchors.py`, in `check_oracle_layout`. Replace `for
missing in sorted(file_set - table_set):` with `for missing in []:
# mutant M2-B2b: extra-file leg unchecked`. Oracle: oracle batch.
Observed: `batch oracle: 9 plants, 8 caught with reason` (`MISSED
oracle plant (extra-file): []`).

M2-C1 — sweep call removed. File `scripts/check_cites.py`, in
`check_doc`. Replace `sweep(no, line, intervals)` with `pass  #
mutant M2-C1: no sweep`. Oracle: cite `--self-test`. Observed: exit
1; red set loses `BAD.md:12`, `:14`, `:17` and gains stale
`allowlist:ok-bare.rs:2`.

M2-C2a — span exemption ignored. File `scripts/check_cites.py`, in
the span loop. Replace `if span in allowlist:` with `if False:  #
mutant M2-C2a: span exemptions ignored`. Oracle: cite `--self-test`.
Observed: exit 1; `GOOD.md should pass, got
['cite-fail\tGOOD.md:8\t`elsewhere/file.rs:99`\tcite-unresolved']`
plus a stale `allowlist:elsewhere/file.rs:99` entry in the red set.

M2-C2b — staleness never fires. File `scripts/check_cites.py`, in
`stale_allowlist_failures`. Replace the list-comprehension `return`
with `return []  # mutant M2-C2b: staleness never fires`. Oracle:
cite `--self-test`. Observed: exit 1; red set loses
`allowlist:stale-entry.rs:1`.

M2-C3 — full out-of-scope resolves. File `scripts/check_cites.py`,
in `resolve` (full branch). Replace the tree-match / `return None,
"cite-out-of-scope"` lines with a first-tree-match return (`if
tree_hit:  # mutant M2-C3: out-of-scope resolves: return
tree_hit[0], None`). Oracle: cite `--self-test`. Observed: exit 1;
red set loses `BAD.md:13`.

M2-C3b — short out-of-scope resolves. File
`scripts/check_cites.py`, in `resolve` (short branch). Mirror of
M2-C3 on the basename match. Oracle: cite `--self-test`. Observed:
exit 1; red set loses `BAD.md:18`.

M2-C4 — short ambiguous takes the first match. File
`scripts/check_cites.py`, in `resolve` (short branch). Replace `if
len(matches) > 1:` / `return None, "cite-ambiguous"` with `if
len(matches) > 1:  # mutant M2-C4: first match wins` / `return
matches[0], None`. Oracle: cite `--self-test`. Observed: exit 1;
red set loses `BAD.md:4`.

M2-C4b — full ambiguous takes the first match. File
`scripts/check_cites.py`, in `resolve` (full branch). Mirror of M2-C4
on the suffix match. Oracle: cite `--self-test`. Observed: exit 1;
red set loses `BAD.md:19`.

M2-C5 — `.rs`-less rule disabled. File `scripts/check_cites.py`, in
the span loop. Replace `elif RS_LESS.fullmatch(span):` with `elif
False:  # mutant M2-C5: shorthands pass`. Oracle: cite `--self-test`.
Observed: exit 1; red set loses `BAD.md:15`.

M2-C6 — bare-continuation loop emptied. File
`scripts/check_cites.py`, in the sweep. Replace `for match in
RAW_CONT.finditer(line):` with `for match in []:  # mutant M2-C6:
bare conts pass`. Oracle: cite `--self-test`. Observed: exit 1; red
set loses `BAD.md:17`.

M2-D1 — build-dir globs removed. File
`scripts/check_anchors.py`, in `find_tool_binary`. Delete the four
`build-dir` glob lines (root and anchor-walk pairs). Oracle: the
fresh `target/<lane>/debug/deps/anchors-*` binary run directly as
`<binary> --exact tool_discovery_finds_build_dir_layout`. Observed:
exit 101; `tool_discovery_finds_build_dir_layout` panics on the
path assertion (discovery returns the ambient checkout binary, not
the fixture build-dir binary).

M2-D2 — typed refusal removed. File `scripts/check_anchors.py`, in
`run_check`. Delete the `refusal = missing_tool_refusal(…)` / `if
refusal is not None:` / `return … {"tool": refusal}` lines (replaced
with `pass  # mutant M2-D2: no typed refusal`). Oracle: `<binary>
--exact tool_absence_refuses_typed`. Observed: exit 101; the probe's
exact `failures == ["tool"]` assertion fails (every row fails
per-row `query-fail split-tool-missing…` instead of the single typed
refusal — the per-query raise is defense in depth, the early return
is the contract).
