<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Caller inventory for `scopekit-elf`

Base: `85a4fb307` (v0.7.2; the worktree matches it outside `crates/shared/scopekit-elf/`).

Mechanical inventory: every ELF-reader call and every ELF-shape or
ELF-type mention in non-test code under `src/` and `crates/`, plus the
lane's own readers (`:self` kinds). Generated from records emitted by
`scripts/check-callers.py --emit-records` plus the explicit decision
tables in the fix report; the checker re-verifies this file with strict
set equality in both directions:

```
python3 -I crates/shared/scopekit-elf/scripts/check-callers.py
```

## Method

Two layers. API calls: the project's own ELF entry points (manifest
`elf` API, `src`-private parsers), `object::File` parse entries,
`memmap2::` mappings, and ELF-distinctive method calls (any receiver;
name collisions row OUT). Exact mentions: ELF byte and layout
vocabulary (magic spellings, `PT_`/`DT_`/`ET_`/`EI_` constants,
section/symbol/program field and table names) and moved type names.
`use` lines (through the terminating `;`), comments, and prose inside
plain strings are noise; byte strings count (magic lives in them).
A def line of a ported item is a definition, not a call: it needs a
PORTED row in section 7, and mentions inside ported bodies ride
`port:` to that row's target. Test files keep blanket rows; inline
`#[cfg(test)]` spans are exempt with a printed tally.

Row grammar (site sections 1-5, exactly 7 cells):

```
| `path:line` | `symbol` | `kind` | target-or-owner |
  test-or-dash | IN-or-OUT | notes |
```

kinds: ``exact:<label>``, ``call:<name>``, ``call:m.<name>``, any of
them with a `:self` suffix inside the lane. IN rows mapping to a
parser or query carry ``test:<name>``, ``corpus:<suite>:<name>`` or
``port:<Item>``; other IN rows ride the R3 allowlist with `-`. OUT
rows name a bare owner plus a reason. TEST blanket rows keep the
3-cell glob shape.

## 1. Manifest ELF API call sites

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|-----------------|--------------|-----------|-------|
| `crates/discover/src/discover.rs:116` | `preload_sibling_dependencies` | `call:needed_libraries` | `mapped::needed_libraries` | `test:d5_file_conveniences_match_the_composition` | IN | consumer query |
| `crates/manifest/src/elf.rs:106` | `ElfTableBounds::span_refusal` | `call:m.table_bytes` | `bounds::ElfTableBounds::span_refusal` | `port:span_refusal` | IN | inside ported item |
| `crates/manifest/src/elf.rs:181` | `is_gate_refusal_reason` | `call:is_format_refusal_reason` | `error::ElfError::is_gate_refusal` | `port:is_gate_refusal_reason` | IN | inside ported item |
| `crates/manifest/src/elf.rs:181` | `is_gate_refusal_reason` | `call:is_table_cap_reason` | `error::ElfError::is_gate_refusal` | `port:is_gate_refusal_reason` | IN | inside ported item |
| `crates/manifest/src/elf.rs:270` | `table_bounds_from_header` | `call:object-parse` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:588` | `read_table_bounds` | `call:read_table_bounds_with` | `bounds::read_table_bounds` | `port:read_table_bounds` | IN | inside ported item |
| `crates/manifest/src/elf.rs:616` | `read_table_bounds_with` | `call:table_bounds_from_header` | `bounds::read_table_bounds_with` | `port:read_table_bounds_with` | IN | inside ported item |
| `crates/manifest/src/elf.rs:706` | `gate_table_bounds` | `call:table_bounds_from_header` | `snapshot::ElfSnapshot::from_vec` | `port:gate_table_bounds` | IN | inside ported item |
| `crates/manifest/src/elf.rs:741` | `classified_object` | `call:object-parse` | `snapshot::ElfSnapshot::from_vec` | `port:classified_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:765` | `parse` | `call:classified_object` | `snapshot::ElfSnapshot::defined_symbol` | `port:parse` | IN | inside ported item |
| `crates/manifest/src/elf.rs:812` | `classified_validated_object` | `call:classified_object` | `classify::ValidatedObject` | `port:classified_validated_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:940` | `ElfSnapshot::from_data` | `call:classified_object` | `snapshot::ElfSnapshot::from_vec` | `port:from_data` | IN | inside ported item |
| `crates/manifest/src/elf.rs:972` | `ElfSnapshot::defined_symbol` | `call:m.dynamic_symbols` | `snapshot::ElfSnapshot::defined_symbol` | `port:defined_symbol` | IN | inside ported item |
| `crates/manifest/src/elf.rs:973` | `ElfSnapshot::defined_symbol` | `call:m.is_definition` | `snapshot::ElfSnapshot::defined_symbol` | `port:defined_symbol` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1006` | `ElfSnapshot::defined_symbol_virtual_address` | `call:m.dynamic_symbols` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `port:defined_symbol_virtual_address` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1007` | `ElfSnapshot::defined_symbol_virtual_address` | `call:m.is_definition` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `port:defined_symbol_virtual_address` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1039` | `ElfSnapshot::exports_matching` | `call:classified_validated_object` | `snapshot::ElfSnapshot::exports_matching` | `port:exports_matching` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1040` | `ElfSnapshot::exports_matching` | `call:exports_matching_in_object` | `snapshot::ElfSnapshot::exports_matching` | `port:exports_matching` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1121` | `raw_scan_facts_from_bytes` | `call:classified_validated_object` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1262` | `raw_scan_facts_from_bytes` | `call:exports_matching_in_object` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1296` | `read_raw_scan_facts_bounded` | `call:memmap` | `mapped::read_raw_scan_facts_bounded` | `port:read_raw_scan_facts_bounded` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1317` | `exports_matching_in_object` | `call:m.dynamic_symbols` | `classify::ValidatedObject::export_walk` | `port:exports_matching_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1332` | `exports_matching_in_object` | `call:m.is_definition` | `classify::ValidatedObject::export_walk` | `port:exports_matching_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1360` | `function_starts_in_object` | `call:m.dynamic_symbols` | `classify::ValidatedObject::function_starts` | `port:function_starts_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1361` | `function_starts_in_object` | `call:m.is_definition` | `classify::ValidatedObject::function_starts` | `port:function_starts_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1368` | `function_starts_in_object` | `call:m.section_by_name` | `classify::ValidatedObject::function_starts` | `port:function_starts_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1613` | `export_facts_from_mmap` | `call:classified_validated_object` | `mapped::read_export_facts` | `port:export_facts_from_mmap` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1614` | `export_facts_from_mmap` | `call:exports_matching_in_object` | `mapped::read_export_facts` | `port:export_facts_from_mmap` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1644` | `read_export_facts` | `call:memmap` | `mapped::read_export_facts` | `port:read_export_facts` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1671` | `read_export_facts_bounded` | `call:memmap` | `mapped::read_export_facts_bounded` | `port:read_export_facts_bounded` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1683` | `exports_matching` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::exports_matching` | `port:exports_matching` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1683` | `exports_matching` | `call:m.exports_matching` | `snapshot::ElfSnapshot::exports_matching` | `port:exports_matching` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1698` | `needed_libraries` | `call:memmap` | `mapped::needed_libraries` | `port:needed_libraries` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1703` | `needed_libraries_from_mmap` | `call:classified_validated_object` | `mapped::needed_libraries` | `port:needed_libraries_from_mmap` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1739` | `symbol_file_offset` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::defined_symbol` | `port:symbol_file_offset` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1740` | `symbol_file_offset` | `call:m.defined_symbol` | `snapshot::ElfSnapshot::defined_symbol` | `port:symbol_file_offset` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1750` | `entry_file_offset` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::entry_file_offset` | `port:entry_file_offset` | IN | inside ported item |
| `crates/manifest/src/identity.rs:300` | `inspect_file_with_reader_exporting` | `call:classified_validated_object` | `classify::ValidatedObject` | - | IN | R3 edge |
| `crates/manifest/src/identity.rs:305` | `inspect_file_with_reader_exporting` | `call:m.build_id` | `classify::ValidatedObject::build_id` | `test:d6_inspection_facts_match_validated_object` | IN | consumer query |
| `crates/manifest/src/identity.rs:334` | `inspect_file_with_reader_exporting` | `call:exports_matching_in_object` | `classify::ValidatedObject::export_walk` | - | IN | R3 edge |
| `crates/manifest/src/identity.rs:336` | `inspect_file_with_reader_exporting` | `call:function_starts_in_object` | `classify::ValidatedObject::function_starts` | - | IN | R3 edge |
| `crates/shared/scopekit-elf/oracle/src/oracle_engine_elf.rs:138` | `emit_loader_state` | `call:ElfSnapshot_read:self` | `snapshot::ElfSnapshot::from_vec` | - | IN | scratch oracle drives the old entry |
| `crates/shared/scopekit-elf/src/bounds.rs:104` | `ElfTableBounds::span_refusal` | `call:m.table_bytes:self` | `bounds::ElfTableBounds::span_refusal` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:216` | `table_bounds_from_header` | `call:object-parse:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:538` | `read_table_bounds` | `call:read_table_bounds_with:self` | `bounds::read_table_bounds` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:573` | `read_table_bounds_with` | `call:table_bounds_from_header:self` | `bounds::read_table_bounds_with` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:64` | `gate_table_bounds` | `call:table_bounds_from_header:self` | `classify::gate_table_bounds` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:99` | `classified_object` | `call:object-parse:self` | `classify::classified_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:124` | `parse` | `call:classified_object:self` | `classify::parse` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:171` | `classified_validated_object` | `call:classified_object:self` | `classify::classified_validated_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:295` | `ValidatedObject::parse` | `call:classified_validated_object:self` | `classify::ValidatedObject::parse` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:317` | `ValidatedObject::export_walk` | `call:exports_matching_in_object:self` | `classify::ValidatedObject::export_walk` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:325` | `ValidatedObject::function_starts` | `call:function_starts_in_object:self` | `classify::ValidatedObject::function_starts` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:338` | `ValidatedObject::build_id` | `call:m.build_id:self` | `classify::ValidatedObject::build_id` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:57` | `exports_matching_in_object` | `call:m.dynamic_symbols:self` | `exports::exports_matching_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:72` | `exports_matching_in_object` | `call:m.is_definition:self` | `exports::exports_matching_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:100` | `function_starts_in_object` | `call:m.dynamic_symbols:self` | `exports::function_starts_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:101` | `function_starts_in_object` | `call:m.is_definition:self` | `exports::function_starts_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:108` | `function_starts_in_object` | `call:m.section_by_name:self` | `exports::function_starts_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:371` | `raw_scan_facts_from_bytes` | `call:classified_validated_object:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:511` | `raw_scan_facts_from_bytes` | `call:exports_matching_in_object:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/mapped.rs:23` | `export_facts_from_mmap` | `call:classified_validated_object:self` | `mapped::export_facts_from_mmap` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/mapped.rs:24` | `export_facts_from_mmap` | `call:exports_matching_in_object:self` | `mapped::export_facts_from_mmap` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/mapped.rs:51` | `read_export_facts` | `call:memmap:self` | `mapped::read_export_facts` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/mapped.rs:86` | `read_export_facts_bounded` | `call:memmap:self` | `mapped::read_export_facts_bounded` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/mapped.rs:119` | `read_raw_scan_facts_bounded` | `call:memmap:self` | `mapped::read_raw_scan_facts_bounded` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/mapped.rs:138` | `needed_libraries` | `call:memmap:self` | `mapped::needed_libraries` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/mapped.rs:145` | `needed_libraries_from_mmap` | `call:classified_validated_object:self` | `mapped::needed_libraries_from_mmap` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/snapshot.rs:38` | `ElfSnapshot::from_vec` | `call:classified_object:self` | `snapshot::ElfSnapshot::from_vec` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/snapshot.rs:70` | `ElfSnapshot::defined_symbol` | `call:m.dynamic_symbols:self` | `snapshot::ElfSnapshot::defined_symbol` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/snapshot.rs:71` | `ElfSnapshot::defined_symbol` | `call:m.is_definition:self` | `snapshot::ElfSnapshot::defined_symbol` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/snapshot.rs:104` | `ElfSnapshot::defined_symbol_virtual_address` | `call:m.dynamic_symbols:self` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/snapshot.rs:105` | `ElfSnapshot::defined_symbol_virtual_address` | `call:m.is_definition:self` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/snapshot.rs:146` | `ElfSnapshot::exports_matching` | `call:classified_validated_object:self` | `snapshot::ElfSnapshot::exports_matching` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/snapshot.rs:147` | `ElfSnapshot::exports_matching` | `call:exports_matching_in_object:self` | `snapshot::ElfSnapshot::exports_matching` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/snapshot.rs:166` | `ElfSnapshot::loader_state_address` | `call:m.abi:self` | `snapshot::ElfSnapshot::loader_state_address` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/snapshot.rs:170` | `ElfSnapshot::loader_state_address` | `call:m.defined_symbol_virtual_address:self` | `snapshot::ElfSnapshot::loader_state_address` | - | IN | lane-internal mention |
| `src/attach/counter_banks.rs:1595` | `retained_binding` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/global_retirement.rs:37` | `held_target_valid` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/global_retirement.rs:202` | `Retirements::select` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/inventory/activation.rs:87` | `InventoryTargets::from_plan` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/inventory/activation.rs:446` | `validate_entry` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/native_retirement.rs:171` | `NativeRetirement::begin_with` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/native_retirement.rs:1169` | `held_target_valid_without_copy` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/native_retirement_fixture.rs:53` | `RetirementFixture::new` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/native_retirement_fixture.rs:1029` | `exported_owner_case` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::from_vec` | `test:d3_snapshot_queries_agree` | IN | constructor call |
| `src/attach/native_retirement_fixture.rs:1031` | `exported_owner_case` | `call:m.exports_matching` | `snapshot::ElfSnapshot::exports_matching` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/attach/native_retirement_fixture.rs:1037` | `exported_owner_case` | `call:m.exports_matching` | `snapshot::ElfSnapshot::exports_matching` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/attach/pid_continuity.rs:372` | `PairBook::seal` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/pid_continuity.rs:431` | `PairBook::stamp_for` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/discovery/engine.rs:9209` | `broad_fixed_pool_module` | `call:m.defined_symbol_virtual_address` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/engine.rs:14806` | `loader_state_address` | `call:m.abi` | `snapshot::ElfSnapshot::loader_state_address` | `port:loader_state_address` | IN | inside ported item |
| `src/discovery/engine.rs:14811` | `loader_state_address` | `call:m.defined_symbol_virtual_address` | `snapshot::ElfSnapshot::loader_state_address` | `port:loader_state_address` | IN | inside ported item |
| `src/discovery/engine.rs:14846` | `loader_elf_facts` | `call:m.abi` | `snapshot::ElfSnapshot::abi` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/engine.rs:14848` | `loader_elf_facts` | `call:m.defined_symbol` | `snapshot::ElfSnapshot::defined_symbol` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/engine.rs:14849` | `loader_elf_facts` | `call:m.is_executable_offset` | `snapshot::ElfSnapshot::is_executable_offset` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/engine.rs:30334` | `Engine::collect_dynamic_export_work` | `call:m.abi` | product Hooks::abi(name) registry lookup, not the ELF query | - | OUT | - |
| `src/discovery/engine.rs:30368` | `Engine::collect_dynamic_export_work` | `call:m.defined_symbol` | `snapshot::ElfSnapshot::defined_symbol` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/engine.rs:30371` | `Engine::collect_dynamic_export_work` | `call:m.is_executable_offset` | `snapshot::ElfSnapshot::is_executable_offset` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/engine.rs:30390` | `Engine::collect_dynamic_export_work` | `call:m.abi` | product Hooks::abi(name) registry lookup, not the ELF query | - | OUT | - |
| `src/discovery/engine.rs:30398` | `Engine::collect_dynamic_export_work` | `call:m.defined_symbol` | `snapshot::ElfSnapshot::defined_symbol` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/engine.rs:30401` | `Engine::collect_dynamic_export_work` | `call:m.is_executable_offset` | `snapshot::ElfSnapshot::is_executable_offset` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/engine.rs:31137` | `Engine::attach_manifest_getters_unsettled` | `call:m.abi` | product Hooks::abi(name) registry lookup, not the ELF query | - | OUT | - |
| `src/discovery/engine.rs:31208` | `Engine::attach_manifest_getters_unsettled` | `call:m.abi` | product Hooks::abi(name) registry lookup, not the ELF query | - | OUT | - |
| `src/discovery/engine.rs:31880` | `Engine::arm_owned_loader_before_release` | `call:m.interpreter` | product PreparedExecutable::interpreter returns the stored loader path | - | OUT | - |
| `src/discovery/engine.rs:31923` | `Engine::arm_owned_loader_before_release` | `call:m.abi` | `snapshot::ElfSnapshot::abi` | `test:d3_snapshot_queries_agree` | IN | real snapshot call; co-located prepared_executable.abi() is stored (stays) |
| `src/discovery/engine.rs:31927` | `Engine::arm_owned_loader_before_release` | `call:m.defined_symbol` | `snapshot::ElfSnapshot::defined_symbol` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/engine.rs:31929` | `Engine::arm_owned_loader_before_release` | `call:m.is_executable_offset` | `snapshot::ElfSnapshot::is_executable_offset` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/inventory_attach_set.rs:1996` | `InventoryAttachSet::add` | `call:m.abi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/discovery/scan.rs:283` | `read_elf_snapshot_with` | `call:ElfSnapshot_read_with_reader` | `snapshot::ElfSnapshot::from_vec` | - | IN | reader-callback constructor; R3 to from_vec composition |
| `src/discovery/scan.rs:382` | `read_raw_scan_facts_budgeted` | `call:m.table_bounds` | `snapshot::ElfSnapshot::table_bounds` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/scan.rs:382` | `read_raw_scan_facts_budgeted` | `call:m.table_entries` | `bounds::ElfTableBounds::table_entries` | `test:d1_table_bounds_from_header_agrees` | IN | consumer query |
| `src/discovery/scan.rs:386` | `read_raw_scan_facts_budgeted` | `call:m.raw_scan_facts` | `snapshot::ElfSnapshot::raw_scan_facts` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/discovery/scan.rs:412` | `read_raw_scan_facts_budgeted` | `call:read_table_bounds` | `bounds::read_table_bounds` | `test:d2_read_table_bounds_agrees` | IN | consumer query |
| `src/discovery/scan.rs:424` | `read_raw_scan_facts_budgeted` | `call:m.span_refusal` | `bounds::ElfTableBounds::span_refusal` | `test:d1_table_bounds_from_header_agrees` | IN | consumer query |
| `src/discovery/scan.rs:428` | `read_raw_scan_facts_budgeted` | `call:m.table_bytes` | `bounds::ElfTableBounds::table_bytes` | `test:d1_table_bounds_from_header_agrees` | IN | consumer query |
| `src/discovery/scan.rs:432` | `read_raw_scan_facts_budgeted` | `call:m.table_entries` | `bounds::ElfTableBounds::table_entries` | `test:d1_table_bounds_from_header_agrees` | IN | consumer query |
| `src/discovery/scan.rs:437` | `read_raw_scan_facts_budgeted` | `call:read_raw_scan_facts_bounded` | `mapped::read_raw_scan_facts_bounded` | `test:d4_mapped_entries_agree` | IN | consumer query |
| `src/discovery/scan.rs:8050` | `provider_facts_for` | `call:is_gate_refusal_reason` | `error::ElfError::is_gate_refusal` | - | IN | R3 edge |
| `src/discovery/scan.rs:10475` | `scan_view_examined_mode` | `call:m.abi` | product Hooks::abi(name) registry lookup, not the ELF query | - | OUT | - |
| `src/discovery/scan.rs:10604` | `scan_view_examined_mode` | `call:m.abi` | product Hooks::abi(name) registry lookup, not the ELF query | - | OUT | - |
| `src/discovery/scan.rs:10704` | `scan_view_examined_mode` | `call:m.abi` | product Hooks::abi(name) registry lookup, not the ELF query | - | OUT | - |
| `src/doctor.rs:1370` | `loader_sample_at` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::from_vec` | `test:d3_snapshot_queries_agree` | IN | constructor call |
| `src/doctor.rs:1373` | `loader_sample_at` | `call:m.interpreter` | `snapshot::ElfSnapshot::interpreter` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/doctor.rs:1380` | `loader_sample_at` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::from_vec` | `test:d3_snapshot_queries_agree` | IN | constructor call |
| `src/doctor.rs:1384` | `loader_sample_at` | `call:m.defined_symbol` | `snapshot::ElfSnapshot::defined_symbol` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/doctor.rs:1387` | `loader_sample_at` | `call:m.is_executable_offset` | `snapshot::ElfSnapshot::is_executable_offset` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/doctor.rs:1388` | `loader_sample_at` | `call:m.abi` | `snapshot::ElfSnapshot::abi` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/doctor.rs:1393` | `loader_sample_at` | `call:m.defined_symbol_virtual_address` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/doctor.rs:1499` | `self_probe_anchor` | `call:symbol_file_offset` | `snapshot::ElfSnapshot::defined_symbol` | `test:d5_file_conveniences_match_the_composition` | IN | consumer query |
| `src/doctor.rs:1612` | `assess_target_readability` | `call:exports_matching` | `snapshot::ElfSnapshot::exports_matching` | `test:d5_file_conveniences_match_the_composition` | IN | consumer query |
| `src/run.rs:351` | `PreparedExecutable::resolve` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::from_vec` | `test:d3_snapshot_queries_agree` | IN | constructor call |
| `src/run.rs:355` | `PreparedExecutable::resolve` | `call:m.interpreter` | `snapshot::ElfSnapshot::interpreter` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/run.rs:367` | `PreparedExecutable::resolve` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::from_vec` | `test:d3_snapshot_queries_agree` | IN | constructor call |
| `src/run.rs:371` | `PreparedExecutable::resolve` | `call:m.abi` | `snapshot::ElfSnapshot::abi` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/run.rs:381` | `PreparedExecutable::resolve` | `call:m.abi` | `snapshot::ElfSnapshot::abi` | `test:d3_snapshot_queries_agree` | IN | consumer query |
| `src/run.rs:528` | `classify_launch_file` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::from_vec` | `test:d3_snapshot_queries_agree` | IN | constructor call |
| `src/run.rs:15061` | `evidence_for` | `call:m.table_entries` | product render Evidence facts, not ElfTableBounds | - | OUT | - |
| `src/*tests*.rs` | whole-file test code | TEST |
| `crates/*/tests/*.rs` | manifest and discover test suites | TEST |
| `crates/shared/scopekit-elf/tests/*` | lane differential and support tests | TEST |

## 2. src-private parser call sites

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|-----------------|--------------|-----------|-------|
| `crates/shared/scopekit-elf/oracle/src/oracle_elf_needed.rs:14` | `emit` | `call:read_elf_needed:self` | `needed::read_needed` | - | IN | scratch oracle drives the old entry |
| `crates/shared/scopekit-elf/oracle/src/oracle_engine_elf.rs:17` | `emit_interp` | `call:read_bounded_interpreter:self` | `interp::read_bounded_interpreter` | - | IN | scratch oracle drives the old entry |
| `crates/shared/scopekit-elf/oracle/src/oracle_engine_elf.rs:139` | `emit_loader_state` | `call:loader_state_address:self` | `snapshot::ElfSnapshot::loader_state_address` | - | IN | scratch oracle drives the old entry |
| `crates/shared/scopekit-elf/oracle/src/oracle_fanotify_elf.rs:16` | `emit` | `call:elf_may_export_entry_points:self` | `strtab::may_export_names` | - | IN | scratch oracle drives the old entry |
| `crates/shared/scopekit-elf/oracle/src/oracle_run_elf.rs:16` | `emit` | `call:is_elf_launch:self` | `classify::is_conventional_elf` | - | IN | scratch oracle drives the old entry |
| `src/discovery/elf_needed.rs:408` | `ExtensiveState::snapshot_watched` | `call:read_elf_needed` | `needed::read_needed` | `corpus:needed:r1_needed_matches_recorded_outcomes` | IN | consumer of recorded entry |
| `src/discovery/elf_needed.rs:799` | `ExtensiveState::resolve_needed` | `call:read_elf_needed` | `needed::read_needed` | `corpus:needed:r1_needed_matches_recorded_outcomes` | IN | consumer of recorded entry |
| `src/discovery/elf_needed.rs:867` | `ExtensiveState::walk_dependencies` | `call:read_elf_needed` | `needed::read_needed` | `corpus:needed:r1_needed_matches_recorded_outcomes` | IN | consumer of recorded entry |
| `src/discovery/engine.rs:14850` | `loader_elf_facts` | `call:loader_state_address` | `snapshot::ElfSnapshot::loader_state_address` | `corpus:loader_state:r5_loader_state_matches_recorded_outcomes` | IN | consumer of recorded entry |
| `src/discovery/engine.rs:19519` | `Engine::loader_locator` | `call:read_bounded_interpreter` | `interp::read_bounded_interpreter` | `corpus:interp:r2_interp_matches_recorded_outcomes` | IN | consumer of recorded entry |
| `src/discovery/engine.rs:31937` | `Engine::arm_owned_loader_before_release` | `call:loader_state_address` | `snapshot::ElfSnapshot::loader_state_address` | `corpus:loader_state:r5_loader_state_matches_recorded_outcomes` | IN | consumer of recorded entry |
| `src/discovery/scan.rs:6912` | `exclude_match` | `call:read_elf_needed` | `needed::read_needed` | `corpus:needed:r1_needed_matches_recorded_outcomes` | IN | consumer of recorded entry |
| `src/fanotify.rs:296` | `prove_with_loader` | `call:elf_may_export_entry_points` | `strtab::may_export_names` | `corpus:strtab:r3_strtab_matches_recorded_outcomes` | IN | consumer of recorded entry |
| `src/run.rs:520` | `classify_launch_file` | `call:is_elf_launch` | `classify::is_conventional_elf` | `corpus:launch:r4_launch_matches_recorded_outcomes` | IN | consumer of recorded entry |

## 3. Layout probe + launch sniffs

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|-----------------|--------------|-----------|-------|
| `crates/shared/scopekit-elf/oracle/src/oracle_engine_layout.rs:18` | `emit` | `call:read_process_table_layout:self` | `layout::conventional_layout` | - | IN | scratch oracle drives the old entry |
| `crates/shared/scopekit-elf/src/classify.rs:43` | `is_conventional_elf` | `exact:elf-magic:self` | `classify::is_conventional_elf` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/interp.rs:56` | `read_bounded_interpreter` | `exact:elf-magic:self` | `interp::read_bounded_interpreter` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/layout.rs:59` | `conventional_layout` | `exact:elf-magic:self` | `layout::conventional_layout` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/needed.rs:115` | `read_needed` | `exact:elf-magic:self` | `needed::read_needed` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/strtab.rs:45` | `may_export_names` | `exact:elf-magic:self` | `strtab::may_export_names` | - | IN | lane-internal mention |
| `src/attach/image_bank_proof.rs:1139` | `fixture_symbol_file_offset` | `exact:elf-magic` | product fixture ELF writer/blob, test support, not a reader | - | OUT | - |
| `src/attach/image_bank_proof.rs:2594` | `call_edges` | `exact:elf-magic` | product fixture ELF writer/blob, test support, not a reader | - | OUT | - |
| `src/attach/image_bank_proof.rs:2700` | `map_edges` | `exact:elf-magic` | product fixture ELF writer/blob, test support, not a reader | - | OUT | - |
| `src/attach/native_retirement_fixture.rs:971` | `exported_owner_case` | `exact:elf-magic` | product fixture ELF writer/blob, test support, not a reader | - | OUT | - |
| `src/discovery/elf_needed.rs:1061` | `read_elf_needed` | `exact:elf-magic` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/engine.rs:13739` | `lower_heap_publication_record` | `call:read_process_table_layout` | `layout::conventional_layout` | `corpus:layout:r6_layout_matches_recorded_outcomes` | IN | consumer of recorded entry |
| `src/discovery/engine.rs:14732` | `read_bounded_interpreter` | `exact:elf-magic` | `interp::read_bounded_interpreter` | `port:read_bounded_interpreter` | IN | inside ported item |
| `src/discovery/engine.rs:30049` | `Engine::read_process_table_layout` | `exact:elf-magic` | `layout::conventional_layout` | `port:read_process_table_layout` | IN | inside ported item |
| `src/fanotify.rs:293` | `prove_with_loader` | `exact:elf-magic` | product redundant pre-sniff; switch retires it with the elf_may_export_entry_points call | - | OUT | - |
| `src/fanotify.rs:356` | `elf_may_export_entry_points` | `exact:elf-magic` | `strtab::may_export_names` | `port:elf_may_export_entry_points` | IN | inside ported item |
| `src/run.rs:492` | `is_elf_launch` | `exact:elf-magic` | `classify::is_conventional_elf` | `port:is_elf_launch` | IN | inside ported item |

## 4. ELF type mentions

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|-----------------|--------------|-----------|-------|
| `crates/manifest/src/elf.rs:257` | `table_bounds_from_header` | `exact:ElfTableBounds` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:333` | `table_bounds_from_header` | `exact:ElfTableBounds` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:336` | `table_bounds_from_header` | `exact:ElfTableBounds` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:339` | `table_bounds_from_header` | `exact:ElfTableBounds` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:342` | `table_bounds_from_header` | `exact:ElfTableBounds` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:345` | `table_bounds_from_header` | `exact:ElfTableBounds` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:368` | `table_bounds_from_header` | `exact:ElfTableBounds` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:386` | `table_bounds_from_header` | `exact:ElfTableBounds` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:403` | `table_bounds_from_header` | `exact:ElfTableBounds` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:552` | `section_table_range` | `exact:ElfTableBounds` | `bounds::read_table_bounds_with` | `port:section_table_range` | IN | inside ported item |
| `crates/manifest/src/elf.rs:585` | `read_table_bounds` | `exact:ElfTableBounds` | `bounds::read_table_bounds` | `port:read_table_bounds` | IN | inside ported item |
| `crates/manifest/src/elf.rs:598` | `read_table_bounds_with` | `exact:ElfTableBounds` | `bounds::read_table_bounds_with` | `port:read_table_bounds_with` | IN | inside ported item |
| `crates/manifest/src/elf.rs:665` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `crates/manifest/src/elf.rs:685` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `crates/manifest/src/elf.rs:688` | `<top>` | `exact:ElfTableBounds` | `bounds::ElfTableBounds` | - | IN | moved-type mention |
| `crates/manifest/src/elf.rs:699` | `gate_table_bounds` | `exact:ElfTableBounds` | `snapshot::ElfSnapshot::from_vec` | `port:gate_table_bounds` | IN | inside ported item |
| `crates/manifest/src/elf.rs:739` | `classified_object` | `exact:ElfAbi` | `snapshot::ElfSnapshot::from_vec` | `port:classified_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:750` | `classified_object` | `exact:ElfAbi` | `snapshot::ElfSnapshot::from_vec` | `port:classified_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:751` | `classified_object` | `exact:ElfAbi` | `snapshot::ElfSnapshot::from_vec` | `port:classified_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:811` | `classified_validated_object` | `exact:ElfAbi` | `classify::ValidatedObject` | `port:classified_validated_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:953` | `ElfSnapshot::abi` | `exact:ElfAbi` | `snapshot::ElfSnapshot::abi` | `port:abi` | IN | inside ported item |
| `crates/manifest/src/elf.rs:959` | `ElfSnapshot::table_bounds` | `exact:ElfTableBounds` | `snapshot::ElfSnapshot::table_bounds` | `port:table_bounds` | IN | inside ported item |
| `crates/manifest/src/elf.rs:969` | `ElfSnapshot::defined_symbol` | `exact:SymbolFact` | `snapshot::ElfSnapshot::defined_symbol` | `port:defined_symbol` | IN | inside ported item |
| `crates/manifest/src/elf.rs:979` | `ElfSnapshot::defined_symbol` | `exact:SymbolFact` | `snapshot::ElfSnapshot::defined_symbol` | `port:defined_symbol` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1043` | `ElfSnapshot::raw_scan_facts` | `exact:RawScanElfFacts` | `snapshot::ElfSnapshot::raw_scan_facts` | `port:raw_scan_facts` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1120` | `raw_scan_facts_from_bytes` | `exact:RawScanElfFacts` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1263` | `raw_scan_facts_from_bytes` | `exact:RawScanElfFacts` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1283` | `read_raw_scan_facts_bounded` | `exact:RawScanElfFacts` | `mapped::read_raw_scan_facts_bounded` | `port:read_raw_scan_facts_bounded` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1313` | `exports_matching_in_object` | `exact:ExportWalk` | `classify::ValidatedObject::export_walk` | `port:exports_matching_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1343` | `exports_matching_in_object` | `exact:ExportWalk` | `classify::ValidatedObject::export_walk` | `port:exports_matching_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1610` | `export_facts_from_mmap` | `exact:ElfAbi` | `mapped::read_export_facts` | `port:export_facts_from_mmap` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1630` | `read_export_facts` | `exact:ElfAbi` | `mapped::read_export_facts` | `port:read_export_facts` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1656` | `read_export_facts_bounded` | `exact:ElfAbi` | `mapped::read_export_facts_bounded` | `port:read_export_facts_bounded` | IN | inside ported item |
| `crates/manifest/src/identity.rs:84` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `crates/manifest/src/identity.rs:332` | `inspect_file_with_reader_exporting` | `exact:ExportWalk` | `exports::ExportWalk` | - | IN | moved-type mention |
| `src/attach.rs:3156` | `entry_program` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:3167` | `entry_program` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:3185` | `downgrade_entry_program` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:3465` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:4556` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:4569` | `FrozenObjectTable::eligible_slot_with` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:4610` | `retain_from_successful` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:4684` | `group_static_slots_with_roots` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:4706` | `group_static_slots_with_roots` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:5614` | `attach_targets_observed_with_roots` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:5671` | `attach_targets_observed_with_roots_journal` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:5688` | `attach_targets_observed_with_roots_journal` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:10294` | `Session::attach_targets_multi` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach.rs:11195` | `Session::rebuild_affected_groups` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/counter_banks.rs:1595` | `retained_binding` | `exact:ElfAbi` | product retained-state accessor returning stored ElfAbi, not an ELF read | - | OUT | - |
| `src/attach/counter_banks.rs:1651` | `validate_provider_union` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/counter_banks.rs:2179` | `NativeCustody::retain_targets` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/activation.rs:47` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/activation.rs:128` | `InventoryTargets::object_abi` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/activation.rs:501` | `attach_published_entry_with` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/activation.rs:502` | `attach_published_entry_with` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/activation.rs:503` | `attach_published_entry_with` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/activation.rs:504` | `attach_published_entry_with` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/capture.rs:2879` | `entry_program` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/capture.rs:2881` | `entry_program` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/capture.rs:2882` | `entry_program` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/capture.rs:2887` | `info_entry_program` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/capture.rs:2889` | `info_entry_program` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/capture.rs:2890` | `info_entry_program` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/attach/inventory/capture.rs:2898` | `entry_program_for` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/elf_needed.rs:760` | `ExtensiveState::resolve_needed` | `exact:ElfNeeded` | `needed::NeededFacts` | - | IN | moved-type mention |
| `src/discovery/elf_needed.rs:1009` | `BoundedReader::read_at` | `exact:ElfReadFailure` | `needed::NeededError` | - | IN | moved-type mention |
| `src/discovery/elf_needed.rs:1012` | `BoundedReader::read_at` | `exact:ElfReadFailure` | `needed::NeededError` | - | IN | moved-type mention |
| `src/discovery/elf_needed.rs:1015` | `BoundedReader::read_at` | `exact:ElfReadFailure` | `needed::NeededError` | - | IN | moved-type mention |
| `src/discovery/elf_needed.rs:1020` | `BoundedReader::read_at` | `exact:ElfReadFailure` | `needed::NeededError` | - | IN | moved-type mention |
| `src/discovery/elf_needed.rs:1054` | `read_elf_needed` | `exact:ElfNeeded` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1054` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1062` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1067` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1070` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1086` | `read_elf_needed` | `exact:ElfNeeded` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1092` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1096` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1124` | `read_elf_needed` | `exact:ElfNeeded` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1131` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1157` | `read_elf_needed` | `exact:ElfNeeded` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1163` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1171` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1180` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1183` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1188` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1191` | `read_elf_needed` | `exact:ElfReadFailure` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1202` | `read_elf_needed` | `exact:ElfNeeded` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1208` | `extract_name` | `exact:ElfReadFailure` | `needed::NeededError` | - | IN | moved-type mention |
| `src/discovery/elf_needed.rs:1211` | `extract_name` | `exact:ElfReadFailure` | `needed::NeededError` | - | IN | moved-type mention |
| `src/discovery/elf_needed.rs:1216` | `extract_name` | `exact:ElfReadFailure` | `needed::NeededError` | - | IN | moved-type mention |
| `src/discovery/elf_needed.rs:1219` | `extract_name` | `exact:ElfReadFailure` | `needed::NeededError` | - | IN | moved-type mention |
| `src/discovery/engine.rs:14722` | `read_bounded_interpreter` | `exact:ElfAbi` | `interp::read_bounded_interpreter` | `port:read_bounded_interpreter` | IN | inside ported item |
| `src/discovery/engine.rs:14726` | `read_bounded_interpreter` | `exact:ElfAbi` | `interp::read_bounded_interpreter` | `port:read_bounded_interpreter` | IN | inside ported item |
| `src/discovery/engine.rs:14727` | `read_bounded_interpreter` | `exact:ElfAbi` | `interp::read_bounded_interpreter` | `port:read_bounded_interpreter` | IN | inside ported item |
| `src/discovery/engine.rs:14742` | `read_bounded_interpreter` | `exact:ElfAbi` | `interp::read_bounded_interpreter` | `port:read_bounded_interpreter` | IN | inside ported item |
| `src/discovery/engine.rs:14743` | `read_bounded_interpreter` | `exact:ElfAbi` | `interp::read_bounded_interpreter` | `port:read_bounded_interpreter` | IN | inside ported item |
| `src/discovery/engine.rs:14774` | `read_bounded_interpreter` | `exact:ElfAbi` | `interp::read_bounded_interpreter` | `port:read_bounded_interpreter` | IN | inside ported item |
| `src/discovery/engine.rs:14780` | `read_bounded_interpreter` | `exact:ElfAbi` | `interp::read_bounded_interpreter` | `port:read_bounded_interpreter` | IN | inside ported item |
| `src/discovery/engine.rs:14805` | `loader_state_address` | `exact:ElfSnapshot` | `snapshot::ElfSnapshot::loader_state_address` | `port:loader_state_address` | IN | inside ported item |
| `src/discovery/engine.rs:14807` | `loader_state_address` | `exact:ElfAbi` | `snapshot::ElfSnapshot::loader_state_address` | `port:loader_state_address` | IN | inside ported item |
| `src/discovery/engine.rs:14808` | `loader_state_address` | `exact:ElfAbi` | `snapshot::ElfSnapshot::loader_state_address` | `port:loader_state_address` | IN | inside ported item |
| `src/discovery/engine.rs:15014` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/engine.rs:48862` | `Engine::retiring_loader_context` | `exact:SymbolFact` | `classify::SymbolFact` | - | IN | moved-type mention |
| `src/discovery/identity.rs:685` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/identity.rs:746` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/identity.rs:1021` | `RetainedInventoryTarget::abi` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/identity.rs:2984` | `PinnedObjects::abi_for` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/inventory_attach_set.rs:164` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/loader.rs:110` | `<top>` | `exact:SymbolFact` | `classify::SymbolFact` | - | IN | moved-type mention |
| `src/discovery/loader_lifetime.rs:153` | `<top>` | `exact:SymbolFact` | `classify::SymbolFact` | - | IN | moved-type mention |
| `src/discovery/loader_lifetime.rs:154` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/scan.rs:253` | `target_layout` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/scan.rs:255` | `target_layout` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/scan.rs:256` | `target_layout` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/scan.rs:263` | `read_elf_snapshot` | `exact:ElfSnapshot` | `snapshot::ElfSnapshot` | - | IN | moved-type mention |
| `src/discovery/scan.rs:277` | `read_elf_snapshot_with` | `exact:ElfSnapshot` | `snapshot::ElfSnapshot` | - | IN | moved-type mention |
| `src/discovery/scan.rs:1858` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/scan.rs:1889` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/discovery/scan.rs:1890` | `<top>` | `exact:SymbolFact` | `classify::SymbolFact` | - | IN | moved-type mention |
| `src/discovery/scan.rs:4076` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/doctor.rs:1389` | `loader_sample_at` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/doctor.rs:1390` | `loader_sample_at` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/run.rs:308` | `<top>` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |
| `src/run.rs:403` | `PreparedExecutable::abi` | `exact:ElfAbi` | `classify::ElfAbi` | - | IN | moved-type mention |

## 5. Hand-rolled shape mentions

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|-----------------|--------------|-----------|-------|
| `crates/manifest/src/elf.rs:276` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:283` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:284` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:287` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:290` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:293` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:296` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:299` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:302` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:305` | `table_bounds_from_header` | `exact:object-path` | `bounds::table_bounds_from_header` | `port:table_bounds_from_header` | IN | inside ported item |
| `crates/manifest/src/elf.rs:491` | `dyn_span_sizes` | `exact:sh_type` | `bounds::read_table_bounds_with` | `port:dyn_span_sizes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:504` | `dyn_span_sizes` | `exact:sh_size` | `bounds::read_table_bounds_with` | `port:dyn_span_sizes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:509` | `dyn_span_sizes` | `exact:sh_type` | `bounds::read_table_bounds_with` | `port:dyn_span_sizes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:510` | `dyn_span_sizes` | `exact:sh_size` | `bounds::read_table_bounds_with` | `port:dyn_span_sizes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:517` | `dyn_span_sizes` | `exact:sh_type` | `bounds::read_table_bounds_with` | `port:dyn_span_sizes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:518` | `dyn_span_sizes` | `exact:sh_size` | `bounds::read_table_bounds_with` | `port:dyn_span_sizes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:539` | `dyn_span_sizes` | `exact:sh_size` | `bounds::read_table_bounds_with` | `port:dyn_span_sizes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:544` | `dyn_span_sizes` | `exact:sh_size` | `bounds::read_table_bounds_with` | `port:dyn_span_sizes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:739` | `classified_object` | `exact:object-path` | `snapshot::ElfSnapshot::from_vec` | `port:classified_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:764` | `parse` | `exact:object-path` | `snapshot::ElfSnapshot::defined_symbol` | `port:parse` | IN | inside ported item |
| `crates/manifest/src/elf.rs:774` | `validated_segment_ranges` | `exact:object-path` | `snapshot::ElfSnapshot::from_vec` | `port:validated_segment_ranges` | IN | inside ported item |
| `crates/manifest/src/elf.rs:811` | `classified_validated_object` | `exact:object-path` | `classify::ValidatedObject` | `port:classified_validated_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:817` | `file_offset` | `exact:object-path` | `snapshot::ElfSnapshot::defined_symbol` | `port:file_offset` | IN | inside ported item |
| `crates/manifest/src/elf.rs:826` | `executable_file_offset` | `exact:object-path` | `classify::ValidatedObject::function_starts` | `port:executable_file_offset` | IN | inside ported item |
| `crates/manifest/src/elf.rs:831` | `translate_file_offset` | `exact:object-path` | `snapshot::ElfSnapshot::defined_symbol` | `port:translate_file_offset` | IN | inside ported item |
| `crates/manifest/src/elf.rs:852` | `load_memory_contains` | `exact:object-path` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `port:load_memory_contains` | IN | inside ported item |
| `crates/manifest/src/elf.rs:858` | `load_memory_contains` | `exact:PT_LOAD` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `port:load_memory_contains` | IN | inside ported item |
| `crates/manifest/src/elf.rs:860` | `load_memory_contains` | `exact:p_vaddr` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `port:load_memory_contains` | IN | inside ported item |
| `crates/manifest/src/elf.rs:861` | `load_memory_contains` | `exact:p_memsz` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `port:load_memory_contains` | IN | inside ported item |
| `crates/manifest/src/elf.rs:870` | `load_memory_contains` | `exact:object-path` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `port:load_memory_contains` | IN | inside ported item |
| `crates/manifest/src/elf.rs:871` | `load_memory_contains` | `exact:object-path` | `snapshot::ElfSnapshot::defined_symbol_virtual_address` | `port:load_memory_contains` | IN | inside ported item |
| `crates/manifest/src/elf.rs:876` | `interpreter` | `exact:object-path` | `snapshot::ElfSnapshot::from_vec` | `port:interpreter` | IN | inside ported item |
| `crates/manifest/src/elf.rs:883` | `interpreter` | `exact:PT_INTERP` | `snapshot::ElfSnapshot::from_vec` | `port:interpreter` | IN | inside ported item |
| `crates/manifest/src/elf.rs:915` | `interpreter` | `exact:object-path` | `snapshot::ElfSnapshot::from_vec` | `port:interpreter` | IN | inside ported item |
| `crates/manifest/src/elf.rs:916` | `interpreter` | `exact:object-path` | `snapshot::ElfSnapshot::from_vec` | `port:interpreter` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1135` | `raw_scan_facts_from_bytes` | `exact:PT_LOAD` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1139` | `raw_scan_facts_from_bytes` | `exact:p_vaddr` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1140` | `raw_scan_facts_from_bytes` | `exact:p_memsz` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1183` | `raw_scan_facts_from_bytes` | `exact:sh_type` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1189` | `raw_scan_facts_from_bytes` | `exact:sh_name` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1195` | `raw_scan_facts_from_bytes` | `exact:SHT_SYMTAB` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1196` | `raw_scan_facts_from_bytes` | `exact:SHT_STRTAB` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1198` | `raw_scan_facts_from_bytes` | `exact:SHT_HASH` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1199` | `raw_scan_facts_from_bytes` | `exact:SHT_DYNAMIC` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1202` | `raw_scan_facts_from_bytes` | `exact:SHT_DYNSYM` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1217` | `raw_scan_facts_from_bytes` | `exact:sh_addr` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1258` | `raw_scan_facts_from_bytes` | `exact:object-path` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1259` | `raw_scan_facts_from_bytes` | `exact:object-path` | `mapped::read_raw_scan_facts_bounded` | `port:raw_scan_facts_from_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1313` | `exports_matching_in_object` | `exact:object-path` | `classify::ValidatedObject::export_walk` | `port:exports_matching_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1358` | `function_starts_in_object` | `exact:object-path` | `classify::ValidatedObject::function_starts` | `port:function_starts_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1385` | `eh_frame_hdr_starts` | `exact:object-path` | `classify::ValidatedObject::function_starts` | `port:eh_frame_hdr_starts` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1561` | `export_table_bytes` | `exact:object-path` | `mapped::read_export_facts` | `port:export_table_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1586` | `export_table_bytes` | `exact:sh_size` | `mapped::read_export_facts` | `port:export_table_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1598` | `export_table_bytes` | `exact:object-path` | `mapped::read_export_facts` | `port:export_table_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1599` | `export_table_bytes` | `exact:object-path` | `mapped::read_export_facts` | `port:export_table_bytes` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1608` | `export_facts_from_mmap` | `exact:memmap-use` | `mapped::read_export_facts` | `port:export_facts_from_mmap` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1702` | `needed_libraries_from_mmap` | `exact:memmap-use` | `mapped::needed_libraries` | `port:needed_libraries_from_mmap` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1707` | `needed_libraries_in_object` | `exact:object-path` | `mapped::needed_libraries` | `port:needed_libraries_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1717` | `needed_libraries_in_object` | `exact:DT_NEEDED` | `mapped::needed_libraries` | `port:needed_libraries_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1731` | `needed_libraries_in_object` | `exact:object-path` | `mapped::needed_libraries` | `port:needed_libraries_in_object` | IN | inside ported item |
| `crates/manifest/src/elf.rs:1732` | `needed_libraries_in_object` | `exact:object-path` | `mapped::needed_libraries` | `port:needed_libraries_in_object` | IN | inside ported item |
| `crates/shared/scopekit-elf/src/bounds.rs:221` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:230` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:231` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:233` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:236` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:238` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:241` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:243` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:246` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:248` | `table_bounds_from_header` | `exact:object-path:self` | `bounds::table_bounds_from_header` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:442` | `dyn_span_sizes` | `exact:sh_type:self` | `bounds::dyn_span_sizes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:455` | `dyn_span_sizes` | `exact:sh_size:self` | `bounds::dyn_span_sizes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:460` | `dyn_span_sizes` | `exact:sh_type:self` | `bounds::dyn_span_sizes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:461` | `dyn_span_sizes` | `exact:sh_size:self` | `bounds::dyn_span_sizes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:468` | `dyn_span_sizes` | `exact:sh_type:self` | `bounds::dyn_span_sizes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:469` | `dyn_span_sizes` | `exact:sh_size:self` | `bounds::dyn_span_sizes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:490` | `dyn_span_sizes` | `exact:sh_size:self` | `bounds::dyn_span_sizes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/bounds.rs:495` | `dyn_span_sizes` | `exact:sh_size:self` | `bounds::dyn_span_sizes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:97` | `classified_object` | `exact:object-path:self` | `classify::classified_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:123` | `parse` | `exact:object-path:self` | `classify::parse` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:133` | `validated_segment_ranges` | `exact:object-path:self` | `classify::validated_segment_ranges` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:170` | `classified_validated_object` | `exact:object-path:self` | `classify::classified_validated_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:176` | `file_offset` | `exact:object-path:self` | `classify::file_offset` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:185` | `executable_file_offset` | `exact:object-path:self` | `classify::executable_file_offset` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:190` | `translate_file_offset` | `exact:object-path:self` | `classify::translate_file_offset` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:211` | `load_memory_contains` | `exact:object-path:self` | `classify::load_memory_contains` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:217` | `load_memory_contains` | `exact:PT_LOAD:self` | `classify::load_memory_contains` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:217` | `load_memory_contains` | `exact:object-path:self` | `classify::load_memory_contains` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:219` | `load_memory_contains` | `exact:p_vaddr:self` | `classify::load_memory_contains` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:220` | `load_memory_contains` | `exact:p_memsz:self` | `classify::load_memory_contains` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:229` | `load_memory_contains` | `exact:object-path:self` | `classify::load_memory_contains` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:230` | `load_memory_contains` | `exact:object-path:self` | `classify::load_memory_contains` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:236` | `interpreter` | `exact:object-path:self` | `classify::interpreter` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:244` | `interpreter` | `exact:PT_INTERP:self` | `classify::interpreter` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:244` | `interpreter` | `exact:object-path:self` | `classify::interpreter` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:273` | `interpreter` | `exact:object-path:self` | `classify::interpreter` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:274` | `interpreter` | `exact:object-path:self` | `classify::interpreter` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/classify.rs:286` | `<top>` | `exact:object-path:self` | `classify::ValidatedObject` | - | IN | struct field type use |
| `crates/shared/scopekit-elf/src/exports.rs:50` | `exports_matching_in_object` | `exact:object-path:self` | `exports::exports_matching_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:98` | `function_starts_in_object` | `exact:object-path:self` | `exports::function_starts_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:125` | `eh_frame_hdr_starts` | `exact:object-path:self` | `exports::eh_frame_hdr_starts` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:142` | `eh_frame_hdr_starts` | `exact:object-path:self` | `exports::eh_frame_hdr_starts` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:143` | `eh_frame_hdr_starts` | `exact:object-path:self` | `exports::eh_frame_hdr_starts` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:385` | `raw_scan_facts_from_bytes` | `exact:PT_LOAD:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:385` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:389` | `raw_scan_facts_from_bytes` | `exact:p_vaddr:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:390` | `raw_scan_facts_from_bytes` | `exact:p_memsz:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:429` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:432` | `raw_scan_facts_from_bytes` | `exact:sh_type:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:433` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:436` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:438` | `raw_scan_facts_from_bytes` | `exact:sh_name:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:444` | `raw_scan_facts_from_bytes` | `exact:SHT_SYMTAB:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:444` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:445` | `raw_scan_facts_from_bytes` | `exact:SHT_STRTAB:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:445` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:446` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:447` | `raw_scan_facts_from_bytes` | `exact:SHT_HASH:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:447` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:448` | `raw_scan_facts_from_bytes` | `exact:SHT_DYNAMIC:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:448` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:449` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:450` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:451` | `raw_scan_facts_from_bytes` | `exact:SHT_DYNSYM:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:451` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:452` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:453` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:454` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:455` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:456` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:457` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:458` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:459` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:460` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:461` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:466` | `raw_scan_facts_from_bytes` | `exact:sh_addr:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:507` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:508` | `raw_scan_facts_from_bytes` | `exact:object-path:self` | `exports::raw_scan_facts_from_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:533` | `export_table_bytes` | `exact:object-path:self` | `exports::export_table_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:558` | `export_table_bytes` | `exact:sh_size:self` | `exports::export_table_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:570` | `export_table_bytes` | `exact:object-path:self` | `exports::export_table_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:571` | `export_table_bytes` | `exact:object-path:self` | `exports::export_table_bytes` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:579` | `needed_libraries_in_object` | `exact:object-path:self` | `exports::needed_libraries_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:590` | `needed_libraries_in_object` | `exact:DT_NEEDED:self` | `exports::needed_libraries_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:590` | `needed_libraries_in_object` | `exact:object-path:self` | `exports::needed_libraries_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:603` | `needed_libraries_in_object` | `exact:object-path:self` | `exports::needed_libraries_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/exports.rs:604` | `needed_libraries_in_object` | `exact:object-path:self` | `exports::needed_libraries_in_object` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/mapped.rs:18` | `export_facts_from_mmap` | `exact:memmap-use:self` | `mapped::export_facts_from_mmap` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/mapped.rs:144` | `needed_libraries_from_mmap` | `exact:memmap-use:self` | `mapped::needed_libraries_from_mmap` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/needed.rs:158` | `read_needed` | `exact:p_filesz:self` | `needed::read_needed` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/needed.rs:158` | `read_needed` | `exact:p_offset:self` | `needed::read_needed` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/needed.rs:158` | `read_needed` | `exact:p_vaddr:self` | `needed::read_needed` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/needed.rs:172` | `read_needed` | `exact:p_filesz:self` | `needed::read_needed` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/needed.rs:172` | `read_needed` | `exact:p_offset:self` | `needed::read_needed` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/needed.rs:172` | `read_needed` | `exact:p_vaddr:self` | `needed::read_needed` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/needed.rs:174` | `read_needed` | `exact:p_filesz:self` | `needed::read_needed` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/needed.rs:174` | `read_needed` | `exact:p_offset:self` | `needed::read_needed` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/strtab.rs:83` | `may_export_names` | `exact:PT_LOAD:self` | `strtab::may_export_names` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/strtab.rs:85` | `may_export_names` | `exact:PT_DYNAMIC:self` | `strtab::may_export_names` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/strtab.rs:118` | `may_export_names` | `exact:DT_STRTAB:self` | `strtab::may_export_names` | - | IN | lane-internal mention |
| `crates/shared/scopekit-elf/src/strtab.rs:120` | `may_export_names` | `exact:DT_STRSZ:self` | `strtab::may_export_names` | - | IN | lane-internal mention |
| `src/attach/image_bank_proof.rs:1175` | `fixture_symbol_file_offset` | `exact:sh_addr` | product fixture section-header writer, test support | - | OUT | - |
| `src/attach/image_bank_proof.rs:1176` | `fixture_symbol_file_offset` | `exact:sh_offset` | product fixture section-header writer, test support | - | OUT | - |
| `src/attach/image_bank_proof.rs:1178` | `fixture_symbol_file_offset` | `exact:sh_addr` | product fixture section-header writer, test support | - | OUT | - |
| `src/attach/image_bank_proof.rs:1179` | `fixture_symbol_file_offset` | `exact:sh_offset` | product fixture section-header writer, test support | - | OUT | - |
| `src/discovery/d4_zombie_cells.rs:400` | `d4_zombie_helper_main` | `exact:st_size` | product libc stat field, not an ELF section size | - | OUT | - |
| `src/discovery/elf_needed.rs:1104` | `read_elf_needed` | `exact:p_filesz` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1104` | `read_elf_needed` | `exact:p_offset` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1104` | `read_elf_needed` | `exact:p_vaddr` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1118` | `read_elf_needed` | `exact:p_filesz` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1118` | `read_elf_needed` | `exact:p_offset` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1118` | `read_elf_needed` | `exact:p_vaddr` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1120` | `read_elf_needed` | `exact:p_filesz` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/elf_needed.rs:1120` | `read_elf_needed` | `exact:p_offset` | `needed::read_needed` | `port:read_elf_needed` | IN | inside ported item |
| `src/discovery/identity.rs:129` | `pin_of_fd` | `exact:st_size` | product libc stat field, not an ELF section size | - | OUT | - |
| `src/discovery/identity.rs:558` | `pin_from_stat` | `exact:st_size` | product libc stat field, not an ELF section size | - | OUT | - |
| `src/fanotify.rs:395` | `elf_may_export_entry_points` | `exact:PT_LOAD` | `strtab::may_export_names` | `port:elf_may_export_entry_points` | IN | inside ported item |
| `src/fanotify.rs:397` | `elf_may_export_entry_points` | `exact:PT_DYNAMIC` | `strtab::may_export_names` | `port:elf_may_export_entry_points` | IN | inside ported item |
| `src/fanotify.rs:427` | `elf_may_export_entry_points` | `exact:DT_STRTAB` | `strtab::may_export_names` | `port:elf_may_export_entry_points` | IN | inside ported item |
| `src/fanotify.rs:429` | `elf_may_export_entry_points` | `exact:DT_STRSZ` | `strtab::may_export_names` | `port:elf_may_export_entry_points` | IN | inside ported item |
| `src/run.rs:560` | `launch_path_check` | `exact:st_size` | product libc stat field, not an ELF section size | - | OUT | - |

## 6. Deliberate differences

- **D1** (prose exclusion): reason strings naming `PT_INTERP`/
  `DT_NEEDED`/etc. are not readers; the code view (byte strings kept,
  plain strings blanked) drops them before records exist.
- **D2** (free-vs-method): `elf.foo(` records only the method kind;
  path calls (`a::foo(`) keep the free kind.
- **D3** (imports): a `use` counts through its terminating `;`, so
  multi-line import continuations never row.
- **D4** (helpers): manifest-internal helpers ported as module
  internals ride `port:` to the feature's primary public entry (the
  differential test in the PORTED note covers them through it).
- **D5** (collisions OUT): `Hooks::abi(name)`, retained-state
  `.abi()` accessors, `PreparedExecutable` stored accessors, libc
  `st_size` fields, render-Evidence `.table_entries()`, fixture ELF
  writers, and the fanotify caller pre-sniff stay out with owners.
- **D6** (mixed line): `src/discovery/engine.rs:31923` carries a real
  snapshot call plus a stored-field call; the row is IN with a note.
- **D7** (R3 edges): renamed refusal predicates, manifest helpers
  reached from `identity.rs` (d6 proves the composition), and every
  moved-type mention ride the R3 allowlist to the named target.
- **D8** (corpus edges): `src`-private consumers cite the recorded
  suite whose oracle shim drives the same old entry; layout `r6`
  skips environmental `Budget`/`Unstable` arms.
- **D9** (MUST_SWITCH): only calls to the project's own served ELF
  entries must switch; shapes, types, method calls, and direct
  `object`/`memmap2` uses are case-by-case (all live direct uses are
  ELF and ride `port:` or R3 today).
- **D10** (lane rows): `:self` rows are the port's own working calls;
  they need no switch-over. Oracle shims row as `:self` consumers of
  the old entries they record.
- **D11** (read cores): engine `read_exact_at`/`little_*` are called
  only inside ported fns (covered by those rows' recorded pins and
  differentials); `read_object_bytes(_with)` stays OUT toward
  heldfile; `FileExt` methods are unpatterned std primitives;
  `FileSnapshot::read` is file metadata, not an ELF reader.

Port deltas (crate-vs-old differences; mirror-check `deltas` cite
these ids; the uniform `String`-to-`ElfError` error-type swap and the
module-path moves apply everywhere and are not cited per row):

- **P1**: `LayoutError` is new stable vocabulary; the in-tree probe
  collapses every defect to `Unreadable`.
- **P2**: `symbol_file_offset` is absorbed into
  `ElfSnapshot::defined_symbol` (d5 proves the composition).
- **P3**: `is_*_reason` free functions are renamed `ElfError`
  methods (`is_table_cap`, `is_format_refusal`, `is_gate_refusal`).
- **P4**: `from_data`/`read`/`read_with_reader` constructors are
  absorbed into `ElfSnapshot::from_vec`.
- **P5**: internal helpers are restructured under their feature's
  primary public entry (same behavior, proven through it).
- **P6**: hand-rolled ELF constants are absorbed into their port
  (`may_export_names` owns the `PT_`/`DT_` values now).
- **P7**: `ElfNeeded`/`ElfReadFailure` are renamed
  `NeededFacts`/`NeededError`.
- **P8**: the `_in_object` helpers are absorbed into the
  `ValidatedObject::parse` composition (d6 proves it end-to-end).


## 7. Ported items

| Site | Notes | Disposition |
|------|-------|-------------|
| `crates/manifest/src/elf.rs:656` `ElfAbi` | moved type | PORTED (`classify::ElfAbi`) |
| `crates/manifest/src/elf.rs:683` `ElfSnapshot` | moved type | PORTED (`snapshot::ElfSnapshot`) |
| `crates/manifest/src/elf.rs:953` `ElfSnapshot::abi` | d3 | PORTED (`snapshot::ElfSnapshot::abi`) |
| `crates/manifest/src/elf.rs:969` `ElfSnapshot::defined_symbol` | d3/d5 | PORTED (`snapshot::ElfSnapshot::defined_symbol`) |
| `crates/manifest/src/elf.rs:998` `ElfSnapshot::defined_symbol_virtual_address` | d3 | PORTED (`snapshot::ElfSnapshot::defined_symbol_virtual_address`) |
| `crates/manifest/src/elf.rs:1036` `ElfSnapshot::exports_matching` | d3/d5 | PORTED (`snapshot::ElfSnapshot::exports_matching`) |
| `crates/manifest/src/elf.rs:936` `ElfSnapshot::from_data` | absorbed by from_vec (d3) | PORTED (`snapshot::ElfSnapshot::from_vec`) |
| `crates/manifest/src/elf.rs:963` `ElfSnapshot::interpreter` | stored-field accessor moved verbatim | PORTED (`snapshot::ElfSnapshot::interpreter`) |
| `crates/manifest/src/elf.rs:1043` `ElfSnapshot::raw_scan_facts` | d3 | PORTED (`snapshot::ElfSnapshot::raw_scan_facts`) |
| `crates/manifest/src/elf.rs:923` `ElfSnapshot::read` | P4 | PORTED (`snapshot::ElfSnapshot::from_vec`) |
| `crates/manifest/src/elf.rs:928` `ElfSnapshot::read_with_reader` | P4 | PORTED (`snapshot::ElfSnapshot::from_vec`) |
| `crates/manifest/src/elf.rs:959` `ElfSnapshot::table_bounds` | d3 | PORTED (`snapshot::ElfSnapshot::table_bounds`) |
| `crates/manifest/src/elf.rs:50` `ElfTableBounds` | moved type | PORTED (`bounds::ElfTableBounds`) |
| `crates/manifest/src/elf.rs:96` `ElfTableBounds::span_refusal` | d1 | PORTED (`bounds::ElfTableBounds::span_refusal`) |
| `crates/manifest/src/elf.rs:1307` `ExportWalk` | moved type | PORTED (`exports::ExportWalk`) |
| `crates/manifest/src/elf.rs:664` `RawScanElfFacts` | moved type | PORTED (`exports::RawScanElfFacts`) |
| `crates/manifest/src/elf.rs:650` `SymbolFact` | moved type | PORTED (`classify::SymbolFact`) |
| `crates/manifest/src/elf.rs:739` `classified_object` | absorbed by from_vec (d3/d5/d6) | PORTED (`snapshot::ElfSnapshot::from_vec`) |
| `crates/manifest/src/elf.rs:809` `classified_validated_object` | absorbed by parse (d6) | PORTED (`classify::ValidatedObject`) |
| `crates/manifest/src/elf.rs:468` `dyn_span_sizes` | helper, covered through d1/d2 | PORTED (`bounds::read_table_bounds_with`) |
| `crates/manifest/src/elf.rs:1385` `eh_frame_hdr_starts` | helper, covered through d6 | PORTED (`classify::ValidatedObject::function_starts`) |
| `crates/manifest/src/elf.rs:1749` `entry_file_offset` | d5 | PORTED (`snapshot::ElfSnapshot::entry_file_offset`) |
| `crates/manifest/src/elf.rs:826` `executable_file_offset` | helper, covered through d6 | PORTED (`classify::ValidatedObject::function_starts`) |
| `crates/manifest/src/elf.rs:1607` `export_facts_from_mmap` | d4 | PORTED (`mapped::read_export_facts`) |
| `crates/manifest/src/elf.rs:1561` `export_table_bytes` | helper, covered through d4 | PORTED (`mapped::read_export_facts`) |
| `crates/manifest/src/elf.rs:1679` `exports_matching` | free fn absorbed by method (d5) | PORTED (`snapshot::ElfSnapshot::exports_matching`) |
| `crates/manifest/src/elf.rs:1313` `exports_matching_in_object` | d6 | PORTED (`classify::ValidatedObject::export_walk`) |
| `crates/manifest/src/elf.rs:817` `file_offset` | helper, covered through d3 | PORTED (`snapshot::ElfSnapshot::defined_symbol`) |
| `crates/manifest/src/elf.rs:1358` `function_starts_in_object` | d6 | PORTED (`classify::ValidatedObject::function_starts`) |
| `crates/manifest/src/elf.rs:699` `gate_table_bounds` | helper, covered through d3 | PORTED (`snapshot::ElfSnapshot::from_vec`) |
| `crates/manifest/src/elf.rs:876` `interpreter` | free fn absorbed by from_vec (d3) | PORTED (`snapshot::ElfSnapshot::from_vec`) |
| `crates/manifest/src/elf.rs:170` `is_format_refusal_reason` | renamed method (d6) | PORTED (`error::ElfError::is_format_refusal`) |
| `crates/manifest/src/elf.rs:180` `is_gate_refusal_reason` | renamed method (d6) | PORTED (`error::ElfError::is_gate_refusal`) |
| `crates/manifest/src/elf.rs:157` `is_table_cap_reason` | renamed method (d6) | PORTED (`error::ElfError::is_table_cap`) |
| `crates/manifest/src/elf.rs:852` `load_memory_contains` | helper, covered through d3 | PORTED (`snapshot::ElfSnapshot::defined_symbol_virtual_address`) |
| `crates/manifest/src/elf.rs:1692` `needed_libraries` | d5/d8 | PORTED (`mapped::needed_libraries`) |
| `crates/manifest/src/elf.rs:1702` `needed_libraries_from_mmap` | d5 | PORTED (`mapped::needed_libraries`) |
| `crates/manifest/src/elf.rs:1707` `needed_libraries_in_object` | d5 | PORTED (`mapped::needed_libraries`) |
| `crates/manifest/src/elf.rs:764` `parse` | helper, covered through d3 | PORTED (`snapshot::ElfSnapshot::defined_symbol`) |
| `crates/manifest/src/elf.rs:1120` `raw_scan_facts_from_bytes` | d4 | PORTED (`mapped::read_raw_scan_facts_bounded`) |
| `crates/manifest/src/elf.rs:1627` `read_export_facts` | d4/d7/d8 | PORTED (`mapped::read_export_facts`) |
| `crates/manifest/src/elf.rs:1652` `read_export_facts_bounded` | d4 | PORTED (`mapped::read_export_facts_bounded`) |
| `crates/manifest/src/elf.rs:1279` `read_raw_scan_facts_bounded` | d4 | PORTED (`mapped::read_raw_scan_facts_bounded`) |
| `crates/manifest/src/elf.rs:585` `read_table_bounds` | d2/d8 | PORTED (`bounds::read_table_bounds`) |
| `crates/manifest/src/elf.rs:595` `read_table_bounds_with` | d2 | PORTED (`bounds::read_table_bounds_with`) |
| `crates/manifest/src/elf.rs:552` `section_table_range` | helper, covered through d1/d2 | PORTED (`bounds::read_table_bounds_with`) |
| `crates/manifest/src/elf.rs:1738` `symbol_file_offset` | absorbed by method (d5) | PORTED (`snapshot::ElfSnapshot::defined_symbol`) |
| `crates/manifest/src/elf.rs:254` `table_bounds_from_header` | d1/d7/d8 | PORTED (`bounds::table_bounds_from_header`) |
| `crates/manifest/src/elf.rs:830` `translate_file_offset` | helper, covered through d3 | PORTED (`snapshot::ElfSnapshot::defined_symbol`) |
| `crates/manifest/src/elf.rs:773` `validated_segment_ranges` | helper, covered through d3/d6 | PORTED (`snapshot::ElfSnapshot::from_vec`) |
| `src/discovery/elf_needed.rs:983` `ElfNeeded` | moved type | PORTED (`needed::NeededFacts`) |
| `src/discovery/elf_needed.rs:991` `ElfReadFailure` | moved type | PORTED (`needed::NeededError`) |
| `src/discovery/elf_needed.rs:1050` `read_elf_needed` | r1 | PORTED (`needed::read_needed`) |
| `src/discovery/engine.rs:14805` `loader_state_address` | r5 | PORTED (`snapshot::ElfSnapshot::loader_state_address`) |
| `src/discovery/engine.rs:14719` `read_bounded_interpreter` | r2 | PORTED (`interp::read_bounded_interpreter`) |
| `src/discovery/engine.rs:30018` `read_process_table_layout` | probe tail ported (r6) | PORTED (`layout::conventional_layout`) |
| `src/fanotify.rs:331` `elf_may_export_entry_points` | r3; 4 hand consts absorbed (P6) | PORTED (`strtab::may_export_names`) |
| `src/run.rs:484` `is_elf_launch` | r4 | PORTED (`classify::is_conventional_elf`) |

## 8. Switch-over notes

Manifest consumers (section 1): replace the `p11scope_manifest::elf`
call or query with the row's crate target; the cited differential
test pins the behavior. `ElfSnapshot::read` call sites switch to
`snapshot::ElfSnapshot::from_vec` (d3 covers the constructor change).
Retained-state `.abi()` accessors and `Hooks::abi(name)` stay (D5).

`src`-private consumers (section 2): replace with the row's target;
the cited corpus replay pins byte-level behavior. The fanotify
pre-sniff retires with its call (D5).

Layout (section 3): the engine probe call switches to
`layout::conventional_layout` on the 20-byte header the caller
already brackets; brackets, budget, opens, pins, and the `LinuxLayout`
mapping stay engine-side (r6 + unit decision tables).

Type mentions (section 4): re-point the `use` at the row's crate
item; no behavior change (moved types, same shape).

Shape mentions (section 5): ported-body rows move with their PORTED
item; OUT rows (fixtures, stat fields, macro-adjacent prose) stay.

The lane's own `:self` rows and the oracle shims need no switching.
