<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Mutation sweep (round 1)

Every bound, flag and refusal rule in `scopekit-elf` has a killing
test: `scripts/mutation-sweep.py` applies each mutant below to a
pristine checkout, runs its killing test, expects failure, and reverts.
Run: `python3 -I scripts/mutation-sweep.py` from this directory
(through the workspace `TMPDIR`; cargo via `p11-lock`, executed
locally to dodge remote-build clock skew).

Conventions: `lib <path>` runs the unit test in the crate;
`manifest <name>`, `recorded <name>`, `props <name>` run that
integration target's test. A kill means the test fails (or the build
fails) with the mutant applied and passes without it; the script
verifies the green baseline first. After every restore the script
bumps the file mtime past any fingerprint: a bare `rename` restore
resurrects the backup's old mtime and cargo would then run later
gates against the stale mutant binary.

## Bounds and caps

| # | Mutant | Killing test |
|---|---|---|
| M1 | `MAX_PROGRAM_TABLE_BYTES` − 17 (at-vector 65,520 refuses) | `lib bounds::tests::table_caps_refuse_over_cap_and_admit_at_cap` |
| M2 | `MAX_PROGRAM_TABLE_BYTES` → 1171 × 56 | same |
| M3 | `MAX_SECTION_TABLE_BYTES` − 1 | same |
| M4 | `MAX_SECTION_TABLE_BYTES` → 16385 × 64 | same |
| M5 | `span_refusal` dynsym/dynstr order swapped | `lib bounds::tests::span_refusal_checks_spans_before_the_total` |
| M6 | span `>` → `>=` | same (span == window still fits) |
| M7/M8 | `table_bytes`/`table_entries` saturating → wrapping | `lib bounds::tests::table_arithmetic_saturates` |
| M89 | retained table cap halved | `lib interp::tests::program_table_cap_is_64kib` |
| M90a/M90b | table/interp `end <= size` → `< size` | `lib interp::tests::table_end_at_size_admits`, `interp_end_at_size_admits` |
| M91/M92 | interp length `2..=4096` → `1..=` / `..=4095` | `lib interp::tests::interp_length_window_is_2_to_4096` |
| M25 | snapshot interp `> 4096` → `>= 4096` | `lib snapshot::tests::interpreter_length_window_is_1_to_4096` |
| M67/M68 | analysis/capture `>` → `>=` | `lib needed::tests::budgets_void_before_the_read`, `strtab_edges_are_exact` |
| M81 | name length `>` → `>=` | `lib needed::tests::name_length_boundary_is_255` |
| M79 | strtab span `>` → `>=` | `lib needed::tests::strtab_edges_are_exact` |
| M61a/M61b | mapped bounds `>` → `>=` | `lib mapped::tests::bounded_mapping_refuses_past_the_reservation`, `raw_scan_bounded_matches_the_snapshot_facts` |
| M99 | `phentsize < 56` → `<= 56` | `lib strtab::tests::hits_need_only_a_trailing_delimiter` (miss arm) |
| M100 | drop `phnum > 64` | `lib strtab::tests::oversized_tables_refuse_before_reading` |
| M101 | drop dynamic-array size cap | same |
| M103 | drop `strsz == 0` fall-through | `lib strtab::tests::every_parse_doubt_falls_through` |
| M104 | strtab `> 1 MiB` → `>= 1 MiB` | same (1 MiB arm) |
| M45 | drop `min(names.len())` name clamp | `lib snapshot::tests::examined_name_bytes_clamp_to_the_name_table` |
| M44 | name charge ×9 → ×8 | `manifest d3_snapshot_queries_agree` (structural bytes) |
| M65a/M65b | table charge → 0 (mmap / raw-scan) | `lib mapped::tests::demand_paged_exports_agree_with_the_snapshot`, `manifest d3_snapshot_queries_agree` |
| M46 | drop `.min(mmap_len)` table clamp | `lib mapped::tests::overlapping_tables_past_the_file_refuse_as_unproven` |

## Flags, rules and refusals

| # | Mutant | Killing test |
|---|---|---|
| M9a/M9b | `PN_XNUM` → `0xfffe` (gate / locator) | `lib bounds::tests::extended_counts_read_section0`, `probe_reads_only_the_header_and_section0` |
| M10 | `e_shnum == 0` → `== 1` (extended need) | `manifest d8_table_caps_agree_on_every_entry_point` |
| M11 | `shoff == 0` → count 1 | `lib bounds::tests::unreadable_headers_admit_with_zero_bounds` |
| M12 | wrong entry size zeroes count (inverted) | same (header-bytes arm) |
| M13 | lying-span clamp `>` → `>=` | `lib bounds::tests::probe_sizes_dynamic_spans_and_clamps_lying_ones` |
| M14/M15 | `SHT_DYNSYM`/`SHT_DYNAMIC` tags + 1 | same |
| M16 | drop `sh_link == 0` skip | `lib bounds::tests::unlinked_dynsym_sizes_no_string_table` |
| M17 | drop `offset == 0` guard | `lib bounds::tests::section_table_range_needs_a_nonzero_offset` |
| M18–M21 | launch sniff: length/class/machine/endianness gates | `lib classify::tests::launch_sniff_checks_magic_class_endianness_machine` |
| M23 | executable-only translation → unrestricted | `lib classify::tests::function_starts_exclude_data_segment_symbols` |
| M24 | file translation `<` → `<=` | `lib classify::tests::defined_symbol_skips_segment_end_addresses` |
| M26/M27 | drop empty-path / multi-interp refusals | `lib snapshot::tests::interpreter_length_window_is_1_to_4096`, `two_interpreters_refuse` |
| M29 | presence bit reads `wanted` | `lib classify::tests::presence_bit_ignores_symbol_type_and_wanted` |
| M30/M53a/M53b | drop `is_definition` (walk / direct / address) | same test + `manifest` ifunc arms |
| M31/M32 | drop `witness_fault` arms | `lib classify::tests::witness_fault_marks_skipped_symbols` |
| M33 | drop `SymbolKind::Text` filter | `lib classify::tests::function_starts_require_text_kind` |
| M34/M35 | drop `.eh_frame_hdr` proof (version / indirect arms) | `manifest d6` (libc starts shrink) |
| M36–M40 | DWARF pointer-encoding rules | `lib exports::tests::eh_pointer_encodings_read_and_skip`, `eh_leb128_caps_at_ten_bytes_with_sign_extension`, `eh_bases_cover_absolute_pcrel_and_datarel` |
| M41 | range merge `<=` → `<` | `lib exports::tests::merge_keeps_disjoint_sorted_intervals` |
| M47 | collect non-`DT_NEEDED` tags | `lib mapped::tests::needed_libraries_follow_dynamic_order_and_empty_static` |
| M48/M49 | swap dynamic-string error variants | `lib mapped::tests::corrupt_dynamic_strings_refuse_with_named_errors` |
| M50 | empty dynamic → error | `lib mapped::tests::needed_libraries_follow_dynamic_order_and_empty_static` |
| M51 | snapshot constructor order swapped | `lib snapshot::tests::constructor_keeps_interpreter_first_error_precedence` |
| M52/M52b | identical-duplicate folding removed | `lib snapshot::tests::duplicate_definitions_refuse_unless_identical`, `recorded r5_loader_state_matches_recorded_outcomes` |
| M54 | invert load-containment check | `lib snapshot::tests::virtual_symbol_accepts_bss_but_requires_a_complete_span` |
| M55 | span `checked_add` → `wrapping_add` | same (overflow arm) |
| M56 | executable end `<` → `<=` | `lib snapshot::tests::executable_ranges_exclude_their_end` |
| M58/M59 | loader offsets 24/12 ∓ 1 | `lib snapshot::tests::loader_state_address_proves_r_debug`, `loader_state_address_uses_the_ilp32_layout` |
| M60 | loader proof size + 4 → + 5 | `lib snapshot::tests::loader_state_size_is_exact_at_the_segment_end` |
| M63a/M63b | swap bare/prefixed bound texts | `lib mapped::tests::bounded_mapping_refuses_past_the_reservation` |
| M111–M113 | drop `presence` plumbing (mmap / validated / snapshot) | `manifest d4_mapped_entries_agree`, `d6_inspection_facts_match_validated_object`, `d3_snapshot_queries_agree` |
| M66 | charge `saturating_add` → `wrapping_add` | `recorded r1_needed_matches_recorded_outcomes` (saturated arm) |
| M70 | drop `PN_XNUM` malformed arm | `recorded r1` (xnum arm) |
| M71 | `phentsize < min` → `<= min` | `recorded r1` (valid64 arm) |
| M72 | `PT_LOAD` tag → 7 | `recorded r1` (valid64 arm) |
| M73 | first `PT_DYNAMIC` wins → last wins | `lib needed::tests::first_dynamic_wins_and_null_terminates` |
| M74 | dynamic-size multiple check inverted | `recorded r1` (valid64 arm) |
| M75 | drop `DT_NULL` break | `lib needed::tests::first_dynamic_wins_and_null_terminates` |
| M76 | first `DT_SONAME` wins → last wins | same |
| M77 | drop honest-empty rule | `lib needed::tests::static_shapes_are_honestly_empty` |
| M82 | charge after read instead of before | `lib needed::tests::malformed_inputs_refuse_with_charge_kept` |
| M83–M88 | retained class/type/machine/layout/count gates | `lib interp::tests::reads_the_absolute_interp_path_and_abi`, `structural_gates_refuse_with_named_errors` |
| M93/M94 | drop absolute/flat path rules | `lib interp::tests::interp_path_must_be_absolute_terminated_and_flat` |
| M95 | drop multi-interp refusal | `lib interp::tests::two_interps_and_out_of_bounds_spans_refuse` |
| M96 | short pread → silent `Ok` | same (short-table arm) |
| M98 | drop `ET_CORE` negative | `lib strtab::tests::relocatable_core_and_dynamic_less_are_certain_negatives` |
| M102 | drop `DT_NULL` break (strtab scan) | `lib strtab::tests::dynamic_null_terminates_the_tag_scan` |
| M105/M106 | drop `@`/end delimiters | `lib strtab::tests::hits_need_only_a_trailing_delimiter` |
| M107 | match empty names | `lib strtab::tests::empty_names_never_match_and_type_rules_first` |
| M108 | type check after span reads | same (REL + garbage arm) |
| M109/M110 | predicate arm / `||` → `&&` | `lib error::tests::refusal_predicates_match_legacy_prefixes` |

## Shared readers and layout probe (M114-M127)

| # | Site | Mutant | Killing test | Result |
|---|---|---|---|---|
| M114 | `bytes.rs le_u16` | LE decode -> BE | `lib bytes::tests::decodes_little_endian_fields` | killed |
| M115 | `bytes.rs le_u32` | LE decode -> BE | `lib bytes::tests::decodes_little_endian_fields` | killed |
| M116 | `bytes.rs le_u64` | LE decode -> BE | `lib bytes::tests::decodes_little_endian_fields` | killed |
| M117 | `bytes.rs le_u16 panic text` | expect text changed | `lib bytes::tests::short_slices_panic_loudly_u16` | killed |
| M118 | `layout.rs class/machine pairs` | `(1,3)` yields Lp64 | `lib layout::tests::classifies_both_conventional_pairs` | killed |
| M119 | `layout.rs class/machine pairs` | `(2,62)` yields Ilp32 | `lib layout::tests::classifies_both_conventional_pairs` | killed |
| M120 | `layout.rs short gate` | `len < 20` -> `< 19` | `lib layout::tests::refuses_each_defect_with_its_reason` | killed |
| M121 | `layout.rs magic gate` | magic `!=` -> `==` | `lib layout::tests::refuses_each_defect_with_its_reason` | killed |
| M122 | `layout.rs endianness gate` | `header[5] != 1` -> `== 1` | `lib layout::tests::refuses_each_defect_with_its_reason` | killed |
| M123 | `layout.rs version gate` | `header[6] != 1` -> `== 1` | `lib layout::tests::refuses_each_defect_with_its_reason` | killed |
| M124 | `layout.rs class/machine pairs` | `(1,3)` -> `(1,4)` | `lib layout::tests::classifies_both_conventional_pairs` | killed |
| M125 | `layout.rs class/machine pairs` | `(2,62)` -> `(2,63)` | `lib layout::tests::classifies_both_conventional_pairs` | killed |
| M126 | `layout.rs reason text` | Short reason text changed | `lib layout::tests::reasons_are_stable_text` | killed |
| M127 | `layout.rs class/machine pairs` | M119 swap via r6 replay | `recorded r6_layout_matches_recorded_outcomes` | killed |

Per-site totals (from the sweep log above):

- `bytes.rs le_u16`: 1/1 killed
- `bytes.rs le_u32`: 1/1 killed
- `bytes.rs le_u64`: 1/1 killed
- `bytes.rs le_u16 panic text`: 1/1 killed
- `layout.rs class/machine pairs`: 5/5 killed
- `layout.rs short gate`: 1/1 killed
- `layout.rs magic gate`: 1/1 killed
- `layout.rs endianness gate`: 1/1 killed
- `layout.rs version gate`: 1/1 killed
- `layout.rs reason text`: 1/1 killed
- **Total M114-M127: 14/14 killed**

_Generated from `scripts/mutation-sweep.py` (`/tmp/elf-gen-mutation-table.py` in the fix3 report run); results parsed from the delta sweep log._

## Deliberately not swept

- `M22` gate-before-parse order: outcome-equivalent (the gate refuses
  before any walk as a resource property); the probe-byte bound that
  makes it observable is pinned by
  `probe_reads_only_the_header_and_section0`.
- `M42` intersect tie-break, `M43` fill-skip strictness, `M57`
  snapshot presence parameter, `M69` zero-phdr early return, `M80`
  past-end vs unterminated: outcome-equivalent mutants (verified by
  reading both arms; the behaviors they guard are pinned by the
  neighboring rows).
- `M62` 64-bit length fit, `M97` pread offset overflow,
  `LoaderStateOverflow` arm: unreachable by construction on x86-64
  (callers bound the inputs first); the variant texts are pinned by
  `reason_reproduces_every_legacy_text`.
- `M78` strtab containment `<=`: subsumed by the span check plus name
  extraction (any input distinguishing them refuses identically).

## v0.8.1 re-extraction (round 2)

The crate now re-extracts the v0.8.1 owner (`VENDORED.toml`,
`scripts/vendor-owner.py`), so most bounds, flags and refusal rules live
in the vendored copy under `src/owner/`. A mutant that targeted the old
hand-written copy moves to the same text in the vendored file (the
killing test is unchanged and now exercises the owner's code through the
facade); mutants on code that changed shape are rewritten against the
v0.8.1 code; new hand code (the presence scope, the ported prefilter's
layout proofs, the needed reader's loader-view checks) gets new mutants.
The sweep now runs Cargo from the repository root through the release
wrapper (`p11-lock mise exec -- ./scripts/cargo.sh +1.99.1`), with the
target directory from `CARGO_TARGET_DIR`.

Totals: 131 mutants, all killed (two batches plus a rerun of the
reworked ones; `scripts/mutation-sweep.py --check` matches every
pattern). 57 unchanged, 30 moved to the vendored
owner, 35 rewritten, 9 new; M32 and M46
retired (below). First-pass survivors, each closed: M7 and M9a (the old
killing inputs masked the mutant; new tests
`table_sum_saturates_at_the_first_step` and
`extended_phnum_reads_section0_beside_a_real_shnum`), M29 (object maps
STT_GNU_IFUNC to `SymbolKind::Text`, so the first rewrite was equivalent;
split into M29 wanted-gating and M29b kind-gating), M79 (killed by the
re-captured r1 `strsz-huge-span` case), M103/M132/M134 (new test
`negatives_need_the_loader_layout_proven`), M135 (new test
`dynamic_array_must_translate_to_its_offset`), M107 (the `max(1)`
rewrite was equivalent; the guard's job is to keep `windows(0)` from
panicking) and M129 (retargeted to the owner's out-of-segment witness
arm).

| # | Change | File | Mutant | Killing test | Result |
|---|---|---|---|---|---|
| M1 | moved | `src/owner/elf.rs` | `pub const MAX_PROGRAM_TABLE_BYTES: u64 = 64 * 1024;` → `pub const MAX_PROGRAM_TABLE_BYTES: u64 = 64 * 1024 - 17;` | `lib bounds::tests::table_caps_refuse_over_cap_and_admit_at_cap` | killed |
| M2 | moved | `src/owner/elf.rs` | `pub const MAX_PROGRAM_TABLE_BYTES: u64 = 64 * 1024;` → `pub const MAX_PROGRAM_TABLE_BYTES: u64 = 1171 * 56;` | `lib bounds::tests::table_caps_refuse_over_cap_and_admit_at_cap` | killed |
| M3 | moved | `src/owner/elf.rs` | `pub const MAX_SECTION_TABLE_BYTES: u64 = 1024 * 1024;` → `pub const MAX_SECTION_TABLE_BYTES: u64 = 1024 * 1024 - 1;` | `lib bounds::tests::table_caps_refuse_over_cap_and_admit_at_cap` | killed |
| M4 | moved | `src/owner/elf.rs` | `pub const MAX_SECTION_TABLE_BYTES: u64 = 1024 * 1024;` → `pub const MAX_SECTION_TABLE_BYTES: u64 = 16385 * 64;` | `lib bounds::tests::table_caps_refuse_over_cap_and_admit_at_cap` | killed |
| M5 | rewritten | `src/owner/elf_tables.rs` | `if self.dynsym_bytes > window_bytes { return Some(dynsym_span_reason(s…` → `if self.dynstr_bytes > window_bytes { return Some(dynstr_span_reason(s…` | `lib bounds::tests::span_refusal_checks_spans_before_the_total` | killed |
| M6 | moved | `src/owner/elf_tables.rs` | `if self.dynsym_bytes > window_bytes {` → `if self.dynsym_bytes >= window_bytes {` | `lib bounds::tests::span_refusal_checks_spans_before_the_total` | killed |
| M7 | moved | `src/owner/elf_tables.rs` | `.saturating_add(self.program_table_bytes)` → `.wrapping_add(self.program_table_bytes)` | `lib bounds::tests::table_sum_saturates_at_the_first_step` | killed |
| M8 | moved | `src/owner/elf_tables.rs` | `self.program_entries.saturating_add(self.section_entries)` → `self.program_entries.wrapping_add(self.section_entries)` | `lib bounds::tests::table_arithmetic_saturates` | killed |
| M9a | moved | `src/owner/elf_tables.rs` | `let section0 = (e_phnum == 0xffff \|\| e_shnum == 0).then(\|\| {` → `let section0 = (e_phnum == 0xfffe \|\| e_shnum == 0).then(\|\| {` | `lib bounds::tests::extended_phnum_reads_section0_beside_a_real_shnum` | killed |
| M9b | moved | `src/owner/elf_tables.rs` | `let extended = at(o_phnum)? == 0xffff \|\| (at(o_shnum)? == 0 && shoff…` → `let extended = at(o_phnum)? == 0xfffe \|\| (at(o_shnum)? == 0 && shoff…` | `lib bounds::tests::probe_reads_only_the_header_and_section0` | killed |
| M10 | moved | `src/owner/elf_tables.rs` | `let section0 = (e_phnum == 0xffff \|\| e_shnum == 0).then(\|\| {` → `let section0 = (e_phnum == 0xffff \|\| e_shnum == 1).then(\|\| {` | `differential_manifest d8_table_caps_agree_on_every_entry_point` | killed |
| M11 | moved | `src/owner/elf_tables.rs` | `if shoff == 0 { 0` → `if shoff == 0 { 1` | `lib bounds::tests::unreadable_headers_admit_with_zero_bounds` | killed |
| M12 | moved | `src/owner/elf_tables.rs` | `let phnum = if phentsize as usize != phdr {` → `let phnum = if phentsize as usize == phdr {` | `lib bounds::tests::unreadable_headers_admit_with_zero_bounds` | killed |
| M13 | moved | `src/owner/elf_tables.rs` | `if sh_size_raw > file_len {` → `if sh_size_raw >= file_len {` | `lib bounds::tests::probe_sizes_dynamic_spans_and_clamps_lying_ones` | killed |
| M14 | moved | `src/owner/elf_tables.rs` | `if sh_type == 11 {` → `if sh_type == 12 {` | `lib bounds::tests::probe_sizes_dynamic_spans_and_clamps_lying_ones` | killed |
| M15 | moved | `src/owner/elf_tables.rs` | `} else if sh_type == 6 {` → `} else if sh_type == 7 {` | `lib bounds::tests::probe_sizes_dynamic_spans_and_clamps_lying_ones` | killed |
| M16 | moved | `src/owner/elf_tables.rs` | `if link == 0 { continue; }` → `if link == u32::MAX { continue; }` | `lib bounds::tests::unlinked_dynsym_sizes_no_string_table` | killed |
| M17 | moved | `src/owner/elf_tables.rs` | `if offset == 0 { return None; }` → `if offset == u64::MAX { return None; }` | `lib bounds::tests::section_table_range_needs_a_nonzero_offset` | killed |
| M23 | rewritten | `src/owner/loader_view.rs` | `.filter(\|(load, _)\| load.executable)` → `(deleted)` | `lib classify::tests::function_starts_exclude_data_segment_symbols` | killed |
| M24 | rewritten | `src/owner/loader_view.rs` | `if end > load.file_backed_end()? {` → `if end > load.file_backed_end()?.saturating_add(1) {` | `lib classify::tests::defined_symbol_skips_segment_end_addresses` | killed |
| M25 | moved | `src/owner/elf_snapshot.rs` | `if bytes.is_empty() \|\| bytes.len() > MAX_INTERPRETER_BYTES {` → `if bytes.is_empty() \|\| bytes.len() >= MAX_INTERPRETER_BYTES {` | `lib snapshot::tests::interpreter_length_window_is_1_to_4096` | killed |
| M26 | moved | `src/owner/elf_snapshot.rs` | `if path.is_empty() \|\| path.contains(&0) {` → `if path.contains(&0) {` | `lib snapshot::tests::interpreter_length_window_is_1_to_4096` | killed |
| M27 | rewritten | `src/owner/elf_snapshot.rs` | `if found.is_some() { return Err("ELF contains more than one PT_INTERP …` → `if false { return Err("ELF contains more than one PT_INTERP segment".i…` | `lib snapshot::tests::two_interpreters_refuse` | killed |
| M29 | rewritten | `src/owner/elf_exports.rs` | `if crate::presence::named(name) { getter_present = true;` → `if crate::presence::named(name) && wanted.contains(&name) { getter_pre…` | `lib classify::tests::presence_bit_ignores_symbol_type_and_wanted` | killed |
| M29b | new | `src/owner/elf_exports.rs` | `if crate::presence::named(name) { getter_present = true;` → `if crate::presence::named(name) && symbol.kind() != SymbolKind::Text {…` | `lib classify::tests::presence_bit_ignores_symbol_type_and_wanted` | killed |
| M30 | rewritten | `src/owner/elf_exports.rs` | `if !wanted.contains(&name) { continue; } let Some(entry) = raw_entry e…` → `if wanted.contains(&name) { continue; } let Some(entry) = raw_entry el…` | `lib classify::tests::presence_bit_ignores_symbol_type_and_wanted` | killed |
| M31 | moved | `src/owner/elf_exports.rs` | `// symbol was wanted, so the witness may be incomplete. witness_fault …` → `// symbol was wanted, so the witness may be incomplete.` | `lib classify::tests::witness_fault_marks_skipped_symbols` | killed |
| M33 | moved | `src/owner/elf_exports.rs` | `if !symbol.is_definition() \|\| symbol.kind() != SymbolKind::Text {` → `if !symbol.is_definition() {` | `lib classify::tests::function_starts_require_text_kind` | killed |
| M34 | moved | `src/owner/elf_exports.rs` | `if data.len() < 4 \|\| data[0] != 1 {` → `if data.len() < 4 \|\| data[0] != 2 {` | `differential_manifest d6_inspection_facts_match_validated_object` | killed |
| M35 | rewritten | `src/owner/elf_exports.rs` | `if table_enc & 0x80 != 0 {` → `if table_enc & 0x80 == 0 {` | `differential_manifest d6_inspection_facts_match_validated_object` | killed |
| M41 | moved | `src/owner/elf_tables.rs` | `if kept > 0 && start <= ranges[kept - 1].1 {` → `if kept > 0 && start < ranges[kept - 1].1 {` | `lib exports::tests::merge_keeps_disjoint_sorted_intervals` | killed |
| M44 | rewritten | `src/owner/elf_rawscan.rs` | `got_checks.saturating_mul(9).min(names.len() as u64) } }};` → `got_checks.saturating_mul(8).min(names.len() as u64) } }};` | `differential_manifest d3_snapshot_queries_agree` | killed |
| M45 | rewritten | `src/owner/elf_rawscan.rs` | `got_checks.saturating_mul(9).min(names.len() as u64) } }};` → `got_checks.saturating_mul(9) } }};` | `lib snapshot::tests::examined_name_bytes_clamp_to_the_name_table` | killed |
| M47 | rewritten | `src/owner/elf_needed.rs` | `if entry.tag != elf::DT_NEEDED {` → `if entry.tag == elf::DT_NEEDED {` | `lib mapped::tests::needed_libraries_follow_dynamic_order_and_empty_static` | killed |
| M48 | rewritten | `src/owner/elf_needed.rs` | `.map_err(\|_\| "invalid DT_NEEDED string".to_string())?;` → `.map_err(\|_\| "invalid dynamic table".to_string())?;` | `lib mapped::tests::corrupt_dynamic_strings_refuse_with_named_errors` | killed |
| M49 | rewritten | `src/owner/elf_needed.rs` | `.map_err(\|_\| "DT_NEEDED name is not valid UTF-8".to_string())?;` → `.map_err(\|_\| "invalid DT_NEEDED string".to_string())?;` | `lib mapped::tests::corrupt_dynamic_strings_refuse_with_named_errors` | killed |
| M50 | moved | `src/owner/elf_needed.rs` | `return Ok(needed);` → `return Err(ElfError::InvalidDynamicTable);` | `lib mapped::tests::needed_libraries_follow_dynamic_order_and_empty_static` | killed |
| M51 | rewritten | `src/owner/elf_snapshot.rs` | `let interpreter = interpreter(&object)?; let validated_len = data.len(…` → `let validated_len = data.len() as u64; let executable_ranges = validat…` | `lib snapshot::tests::constructor_keeps_interpreter_first_error_precedence` | killed |
| M52 | moved | `src/owner/elf_snapshot.rs` | `Some(previous) if previous == fact => {}` → `Some(previous) if previous != fact => {}` | `lib snapshot::tests::duplicate_definitions_refuse_unless_identical` | killed |
| M52b | moved | `src/owner/elf_snapshot.rs` | `Some(previous) if previous == address => {}` → `Some(previous) if previous != address => {}` | `differential_recorded r5_loader_state_matches_recorded_outcomes` | killed |
| M53a | rewritten | `src/owner/elf_snapshot.rs` | `for symbol in object.dynamic_symbols().chain(object.symbols()) { if sy…` → `for symbol in object.dynamic_symbols().chain(object.symbols()) { if sy…` | `lib classify::tests::presence_bit_ignores_symbol_type_and_wanted` | killed |
| M53b | moved | `src/owner/elf_snapshot.rs` | `if symbol.name() != Ok(name) \|\| !symbol.is_definition() { continue; …` → `if symbol.name() != Ok(name) { continue; } let address = symbol.addres…` | `lib classify::tests::presence_bit_ignores_symbol_type_and_wanted` | killed |
| M54 | moved | `src/owner/elf_snapshot.rs` | `if !load_memory_contains(&object, address, end) {` → `if load_memory_contains(&object, address, end) {` | `lib snapshot::tests::virtual_symbol_accepts_bss_but_requires_a_complete_span` | killed |
| M55 | rewritten | `src/owner/elf_snapshot.rs` | `let end = address .checked_add(size) .ok_or_else(\|\| format!("symbol …` → `let end = address.wrapping_add(size);` | `lib snapshot::tests::virtual_symbol_accepts_bss_but_requires_a_complete_span` | killed |
| M56 | moved | `src/owner/elf_snapshot.rs` | `.any(\|(start, end)\| *start <= offset && offset < *end)` → `.any(\|(start, end)\| *start <= offset && offset <= *end)` | `lib snapshot::tests::executable_ranges_exclude_their_end` | killed |
| M61a | rewritten | `src/owner/elf_exports.rs` | `if file_len > max_retained_bytes {` → `if file_len >= max_retained_bytes {` | `lib mapped::tests::bounded_mapping_refuses_past_the_reservation` | killed |
| M61b | rewritten | `src/owner/elf_rawscan.rs` | `if len > max_retained_bytes {` → `if len >= max_retained_bytes {` | `lib mapped::tests::raw_scan_bounded_matches_the_snapshot_facts` | killed |
| M63a | rewritten | `src/error.rs` | `ElfError::NotRegularFile,` → `(deleted)` | `lib mapped::tests::mapping_failures_take_the_read_failure_shape` | killed |
| M63b | rewritten | `src/error.rs` | `Some(typed) if typed.reason() == reason => typed,` → `Some(typed) => typed,` | `lib error::tests::owner_texts_type_exactly_or_ride_verbatim` | killed |
| M65a | rewritten | `src/mapped.rs` | `crate::presence::with(presence, \|\|` → `crate::presence::with(&[], \|\|` | `lib mapped::tests::raw_scan_bounded_matches_the_snapshot_facts` | killed |
| M65b | moved | `src/owner/elf_rawscan.rs` | `structural_bytes: export_table_bytes(&object, data.len() as u64)` → `structural_bytes: 0u64` | `differential_manifest d3_snapshot_queries_agree` | killed |
| M111 | rewritten | `src/mapped.rs` | `crate::presence::with(presence, \|\|` → `crate::presence::with(&[], \|\|` | `differential_manifest d4_mapped_entries_agree` | killed |
| M112 | rewritten | `src/exports.rs` | `crate::presence::with(presence, \|\| { crate::owner::elf_exports::expo…` → `crate::presence::with(&[], \|\| { crate::owner::elf_exports::exports_m…` | `differential_manifest d6_inspection_facts_match_validated_object` | killed |
| M113 | rewritten | `src/snapshot.rs` | `raw_scan_facts_from_bytes(&self.inner.data, wanted, presence, meter)` → `raw_scan_facts_from_bytes(&self.inner.data, wanted, &[], meter)` | `differential_manifest d3_snapshot_queries_agree` | killed |
| M73 | rewritten | `src/needed.rs` | `let loader = LoaderView::new(loads).dynamic_segments(dynamics);` → `let loader = LoaderView::new(loads).dynamic_segments(1);` | `lib needed::tests::first_dynamic_wins_and_null_terminates` | killed |
| M79 | rewritten | `src/needed.rs` | `let Some(strtab_off) = loader.file_offset(strtab_vaddr, strsz) else {` → `let Some(strtab_off) = loader.file_offset(strtab_vaddr, 1) else {` | `differential_recorded r1_needed_matches_recorded_outcomes` | killed |
| M99 | rewritten | `src/strtab.rs` | `if !(PHDR_64..=MAX_PHENTSIZE).contains(&phentsize) \|\| phnum == 0 \|\…` → `if !(PHDR_64 + 1..=MAX_PHENTSIZE).contains(&phentsize) \|\| phnum == 0…` | `lib strtab::tests::hits_need_only_a_trailing_delimiter` | killed |
| M100 | rewritten | `src/strtab.rs` | `if !(PHDR_64..=MAX_PHENTSIZE).contains(&phentsize) \|\| phnum == 0 \|\…` → `if !(PHDR_64..=MAX_PHENTSIZE).contains(&phentsize) \|\| phnum == 0 {` | `lib strtab::tests::oversized_tables_refuse_before_reading` | killed |
| M102 | rewritten | `src/strtab.rs` | `if tag == 0 { saw_null = true; break; }` → `if tag == 0 { saw_null = true; }` | `lib strtab::tests::dynamic_null_terminates_the_tag_scan` | killed |
| M103 | rewritten | `src/strtab.rs` | `if strsz == 0 \|\| strsz as usize > MAX_STRTAB {` → `if strsz as usize > MAX_STRTAB {` | `lib strtab::tests::negatives_need_the_loader_layout_proven` | killed |
| M105 | rewritten | `src/strtab.rs` | `&& matches!(names.get(at + entry.len()), None \| Some(0) \| Some(b'@')…` → `&& matches!(names.get(at + entry.len()), None \| Some(0))` | `lib strtab::tests::hits_need_only_a_trailing_delimiter` | killed |
| M106 | rewritten | `src/strtab.rs` | `&& matches!(names.get(at + entry.len()), None \| Some(0) \| Some(b'@')…` → `&& matches!(names.get(at + entry.len()), Some(0) \| Some(b'@'))` | `lib strtab::tests::hits_need_only_a_trailing_delimiter` | killed |
| M107 | rewritten | `src/strtab.rs` | `!entry.is_empty() && names .windows(entry.len())` → `names .windows(entry.len())` | `lib strtab::tests::empty_names_never_match_and_type_rules_first` | killed |
| M108 | rewritten | `src/strtab.rs` | `let e_type = half(0x10); if e_type == 1 \|\| e_type == 4 { return Ok(f…` → `let (phoff, phentsize, phnum) = (word(0x20), half(0x36), half(0x38)); …` | `lib strtab::tests::empty_names_never_match_and_type_rules_first` | killed |
| M109 | rewritten | `src/owner/elf.rs` | `reason.starts_with("ELF program-header table is ") \|\| reason.starts_…` → `reason.starts_with("ELF section-header table is ")` | `lib error::tests::refusal_predicates_match_legacy_prefixes` | killed |
| M110 | rewritten | `src/owner/elf.rs` | `is_table_cap_reason(reason) \|\| is_format_refusal_reason(reason)` → `is_table_cap_reason(reason) && is_format_refusal_reason(reason)` | `lib error::tests::refusal_predicates_match_legacy_prefixes` | killed |
| M128 | new | `src/presence.rs` | `NAMES.with(\|names\| *names.borrow_mut() = previous);` → `let _ = previous;` | `lib presence::tests::scopes_nest_and_restore` | killed |
| M129 | new | `src/owner/elf_exports.rs` | `// dropped from the witness, so the witness may be // incomplete. witn…` → `// dropped from the witness, so the witness may be // incomplete.` | `lib classify::tests::witness_fault_marks_skipped_symbols` | killed |
| M130 | new | `src/strtab.rs` | `if tables.sysv_hash.is_none() && tables.gnu_hash.is_none() { return Ok…` → `if tables.sysv_hash.is_none() && tables.gnu_hash.is_none() { return Ok…` | `lib strtab::tests::negatives_need_every_reached_name_confined` | killed |
| M131 | new | `src/strtab.rs` | `let Some(strsz) = strsz else { return Ok(true);` → `let Some(strsz) = strsz else { return Ok(false);` | `lib strtab::tests::relocatable_core_and_dynamic_less_are_certain_negatives` | killed |
| M132 | new | `src/strtab.rs` | `let Some(strtab_offset) = loader.file_offset(strtab, strsz) else {` → `let Some(strtab_offset) = loader.file_offset(strtab, 1) else {` | `lib strtab::tests::negatives_need_the_loader_layout_proven` | killed |
| M133 | new | `src/strtab.rs` | `StrtabPhase::Symbols` → `StrtabPhase::Strtab` | `lib strtab::tests::symbol_read_failures_name_their_phase` | killed |
| M134 | new | `src/strtab.rs` | `if !loader.dynamic_segment_agrees(dyn_vaddr, dyn_offset, dyn_size) {` → `if false {` | `lib strtab::tests::negatives_need_the_loader_layout_proven` | killed |
| M135 | new | `src/needed.rs` | `if !loader.dynamic_segment_agrees(dyn_vaddr, dyn_off, dyn_filesz) {` → `if false {` | `lib needed::tests::dynamic_array_must_translate_to_its_offset` | killed |

Retired:

- `M32` (the second witness-fault arm): that arm moved into the owner
  walk; M129 now covers the owner's out-of-segment witness arm, and M31
  the unreadable-name arm.
- `M46` (table charge clamped to the mapped length): there is no mapping
  any more; bounded reads charge the retained prefix, and
  `mapped::tests::overlapping_tables_past_the_file_refuse_as_unproven` now asserts
  the v0.8.1 refusal.
