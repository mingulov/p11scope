#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Round-1 mutation sweep for scopekit-elf (see MUTATION.md).

Applies each mutant to a pristine file, runs its killing test, expects
failure, and reverts. Usage from this directory:
    python3 -I scripts/mutation-sweep.py [--list] [--only M1,M2,...]
"""
import fcntl
import os
import signal
import subprocess
import sys

CRATE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P11_LOCK = os.environ.get(
    "P11_LOCK_BIN", "/home/user/src/m/p11scope-ws/muse/bin/p11-lock"
)

# The currently applied mutant (backup, path), restored on SIGTERM so a
# killed sweep never leaks a mutant into the tree.
CURRENT = []


def _restore(backup, path):
    """Restore the pristine file and bump its mtime past any fingerprint.

    `rename` resurrects the backup's old mtime, which cargo reads as
    "older than the mutant build" and skips rebuilding — every later
    gate would then run the stale mutant binary. Bumping the mtime
    forces the next build to recompile pristine sources.
    """
    os.rename(backup, path)
    os.utime(path, None)


def _on_term(signum, frame):
    while CURRENT:
        backup, path = CURRENT.pop()
        try:
            _restore(backup, path)
        except OSError:
            pass
    sys.exit(143)


signal.signal(signal.SIGTERM, _on_term)

# (id, file, old, new, target, killing test, replace_all, occurrence)
# target "lib" runs the unit test; otherwise the integration target name.
MUTANTS = [
    ("M1", "src/bounds.rs",
     "pub const MAX_PROGRAM_TABLE_BYTES: u64 = 64 * 1024;",
     "pub const MAX_PROGRAM_TABLE_BYTES: u64 = 64 * 1024 - 17;",
     "lib", "bounds::tests::table_caps_refuse_over_cap_and_admit_at_cap", False, 1),
    ("M2", "src/bounds.rs",
     "pub const MAX_PROGRAM_TABLE_BYTES: u64 = 64 * 1024;",
     "pub const MAX_PROGRAM_TABLE_BYTES: u64 = 1171 * 56;",
     "lib", "bounds::tests::table_caps_refuse_over_cap_and_admit_at_cap", False, 1),
    ("M3", "src/bounds.rs",
     "pub const MAX_SECTION_TABLE_BYTES: u64 = 1024 * 1024;",
     "pub const MAX_SECTION_TABLE_BYTES: u64 = 1024 * 1024 - 1;",
     "lib", "bounds::tests::table_caps_refuse_over_cap_and_admit_at_cap", False, 1),
    ("M4", "src/bounds.rs",
     "pub const MAX_SECTION_TABLE_BYTES: u64 = 1024 * 1024;",
     "pub const MAX_SECTION_TABLE_BYTES: u64 = 16385 * 64;",
     "lib", "bounds::tests::table_caps_refuse_over_cap_and_admit_at_cap", False, 1),
    ("M5", "src/bounds.rs",
     """        if self.dynsym_bytes > window_bytes {
            return Some(ElfError::DynsymSpan {
                span_bytes: self.dynsym_bytes,
                window_bytes,
            });
        }
        if self.dynstr_bytes > window_bytes {
            return Some(ElfError::DynstrSpan {
                span_bytes: self.dynstr_bytes,
                window_bytes,
            });
        }""",
     """        if self.dynstr_bytes > window_bytes {
            return Some(ElfError::DynstrSpan {
                span_bytes: self.dynstr_bytes,
                window_bytes,
            });
        }
        if self.dynsym_bytes > window_bytes {
            return Some(ElfError::DynsymSpan {
                span_bytes: self.dynsym_bytes,
                window_bytes,
            });
        }""",
     "lib", "bounds::tests::span_refusal_checks_spans_before_the_total", False, 1),
    ("M6", "src/bounds.rs",
     "        if self.dynsym_bytes > window_bytes {",
     "        if self.dynsym_bytes >= window_bytes {",
     "lib", "bounds::tests::span_refusal_checks_spans_before_the_total", False, 1),
    ("M7", "src/bounds.rs",
     ".saturating_add(self.program_table_bytes)",
     ".wrapping_add(self.program_table_bytes)",
     "lib", "bounds::tests::table_arithmetic_saturates", False, 1),
    ("M8", "src/bounds.rs",
     "self.program_entries.saturating_add(self.section_entries)",
     "self.program_entries.wrapping_add(self.section_entries)",
     "lib", "bounds::tests::table_arithmetic_saturates", False, 1),
    ("M9a", "src/bounds.rs",
     "    let section0 = (e_phnum == 0xffff || e_shnum == 0).then(|| {",
     "    let section0 = (e_phnum == 0xfffe || e_shnum == 0).then(|| {",
     "lib", "bounds::tests::extended_counts_read_section0", False, 1),
    ("M9b", "src/bounds.rs",
     "    let extended = at(o_phnum)? == 0xffff || (at(o_shnum)? == 0 && shoff != 0);",
     "    let extended = at(o_phnum)? == 0xfffe || (at(o_shnum)? == 0 && shoff != 0);",
     "lib", "bounds::tests::probe_reads_only_the_header_and_section0", False, 1),
    ("M10", "src/bounds.rs",
     "    let section0 = (e_phnum == 0xffff || e_shnum == 0).then(|| {",
     "    let section0 = (e_phnum == 0xffff || e_shnum == 1).then(|| {",
     "differential_manifest", "d8_table_caps_agree_on_every_entry_point", False, 1),
    ("M11", "src/bounds.rs",
     "        if shoff == 0 {\n            0",
     "        if shoff == 0 {\n            1",
     "lib", "bounds::tests::unreadable_headers_admit_with_zero_bounds", False, 1),
    ("M12", "src/bounds.rs",
     "    let phnum = if phentsize as usize != phdr {",
     "    let phnum = if phentsize as usize == phdr {",
     "lib", "bounds::tests::unreadable_headers_admit_with_zero_bounds", False, 1),
    ("M13", "src/bounds.rs",
     "if sh_size_raw > file_len {",
     "if sh_size_raw >= file_len {",
     "lib", "bounds::tests::probe_sizes_dynamic_spans_and_clamps_lying_ones", True, 1),
    ("M14", "src/bounds.rs",
     "        if sh_type == 11 {",
     "        if sh_type == 12 {",
     "lib", "bounds::tests::probe_sizes_dynamic_spans_and_clamps_lying_ones", False, 1),
    ("M15", "src/bounds.rs",
     "        } else if sh_type == 6 {",
     "        } else if sh_type == 7 {",
     "lib", "bounds::tests::probe_sizes_dynamic_spans_and_clamps_lying_ones", False, 1),
    ("M16", "src/bounds.rs",
     "        if link == 0 {\n            continue;\n        }",
     "        if link == u32::MAX {\n            continue;\n        }",
     "lib", "bounds::tests::unlinked_dynsym_sizes_no_string_table", False, 1),
    ("M17", "src/bounds.rs",
     "    if offset == 0 {\n        return None;\n    }",
     "    if offset == u64::MAX {\n        return None;\n    }",
     "lib", "bounds::tests::section_table_range_needs_a_nonzero_offset", False, 1),
    ("M18", "src/classify.rs",
     "    if file.read_at(&mut header, 0).unwrap_or(0) != 20 {",
     "    if file.read_at(&mut header, 0).unwrap_or(0) != 19 {",
     "lib", "classify::tests::launch_sniff_checks_magic_class_endianness_machine", False, 1),
    ("M19", "src/classify.rs",
     "        && (class == 1 || class == 2)",
     "        && class == 1",
     "lib", "classify::tests::launch_sniff_checks_magic_class_endianness_machine", False, 1),
    ("M20", "src/classify.rs",
     "        && (machine == 3 || machine == 62)",
     "        && machine == 3",
     "lib", "classify::tests::launch_sniff_checks_magic_class_endianness_machine", False, 1),
    ("M21", "src/classify.rs",
     "        && header[5] == 1",
     "        && header[5] != 1",
     "lib", "classify::tests::launch_sniff_checks_magic_class_endianness_machine", False, 1),
    ("M23", "src/classify.rs",
     "    translate_file_offset(object, address, true)",
     "    translate_file_offset(object, address, false)",
     "lib", "classify::tests::function_starts_exclude_data_segment_symbols", False, 1),
    ("M24", "src/classify.rs",
     "        (delta < file_size)",
     "        (delta <= file_size)",
     "lib", "classify::tests::defined_symbol_skips_segment_end_addresses", False, 1),
    ("M25", "src/classify.rs",
     "                if bytes.is_empty() || bytes.len() > MAX_INTERPRETER_BYTES {",
     "                if bytes.is_empty() || bytes.len() >= MAX_INTERPRETER_BYTES {",
     "lib", "snapshot::tests::interpreter_length_window_is_1_to_4096", False, 1),
    ("M26", "src/classify.rs",
     "                if path.is_empty() || path.contains(&0) {",
     "                if path.contains(&0) {",
     "lib", "snapshot::tests::interpreter_length_window_is_1_to_4096", False, 1),
    ("M27", "src/classify.rs",
     "                if found.is_some() {\n                    return Err(ElfError::MultipleInterp);\n                }\n",
     "",
     "lib", "snapshot::tests::two_interpreters_refuse", False, 1),
    ("M29", "src/exports.rs",
     "        if presence.contains(&name) {",
     "        if wanted.contains(&name) {",
     "lib", "classify::tests::presence_bit_ignores_symbol_type_and_wanted", False, 1),
    ("M30", "src/exports.rs",
     "        if !wanted.contains(&name) || !symbol.is_definition() {",
     "        if !wanted.contains(&name) {",
     "lib", "classify::tests::presence_bit_ignores_symbol_type_and_wanted", False, 1),
    ("M31", "src/exports.rs",
     "            // symbol was wanted, so the witness may be incomplete.\n            witness_fault = true;",
     "            // symbol was wanted, so the witness may be incomplete.",
     "lib", "classify::tests::witness_fault_marks_skipped_symbols", False, 1),
    ("M32", "src/exports.rs",
     "            // the witness, so the witness may be incomplete.\n            witness_fault = true;",
     "            // the witness, so the witness may be incomplete.",
     "lib", "classify::tests::witness_fault_marks_skipped_symbols", False, 1),
    ("M33", "src/exports.rs",
     "        if !symbol.is_definition() || symbol.kind() != SymbolKind::Text {",
     "        if !symbol.is_definition() {",
     "lib", "classify::tests::function_starts_require_text_kind", False, 1),
    ("M34", "src/exports.rs",
     "    if data.len() < 4 || data[0] != 1 {",
     "    if data.len() < 4 || data[0] != 2 {",
     "differential_manifest", "d6_inspection_facts_match_validated_object", False, 1),
    ("M35", "src/exports.rs",
     "    if table_enc & 0x80 != 0 {\n        return starts;\n    }\n    let address_size = match",
     "    if table_enc & 0x80 == 0 {\n        return starts;\n    }\n    let address_size = match",
     "differential_manifest", "d6_inspection_facts_match_validated_object", False, 1),
    ("M36", "src/exports.rs",
     "end - pos > 10",
     "end - pos > 9",
     "lib", "exports::tests::eh_leb128_caps_at_ten_bytes_with_sign_extension", True, 1),
    ("M37", "src/exports.rs",
     "        0x10 => (section_address as i64).wrapping_add(pos as i64),",
     "        0x10 => section_address as i64,",
     "lib", "exports::tests::eh_bases_cover_absolute_pcrel_and_datarel", False, 1),
    ("M38", "src/exports.rs",
     "        0x30 => section_address as i64,",
     "        0x30 => 0,",
     "lib", "exports::tests::eh_bases_cover_absolute_pcrel_and_datarel", False, 1),
    ("M39", "src/exports.rs",
     "                value |= !0 << shift;\n",
     "",
     "lib", "exports::tests::eh_leb128_caps_at_ten_bytes_with_sign_extension", False, 1),
    ("M40", "src/exports.rs",
     "                if shift < 64 {\n                    value |= u64::from(byte & 0x7f) << shift;\n                }",
     "                if shift < 128 {\n                    value |= u64::from(byte & 0x7f) << shift;\n                }",
     "lib", "exports::tests::eh_leb128_caps_at_ten_bytes_with_sign_extension", False, 1),
    ("M41", "src/exports.rs",
     "        if kept > 0 && start <= ranges[kept - 1].1 {",
     "        if kept > 0 && start < ranges[kept - 1].1 {",
     "lib", "exports::tests::merge_keeps_disjoint_sorted_intervals", False, 1),
    ("M44", "src/exports.rs",
     "got_checks.saturating_mul(9).min(names.len() as u64)",
     "got_checks.saturating_mul(8).min(names.len() as u64)",
     "differential_manifest", "d3_snapshot_queries_agree", False, 1),
    ("M45", "src/exports.rs",
     "got_checks.saturating_mul(9).min(names.len() as u64)",
     "got_checks.saturating_mul(9)",
     "lib", "snapshot::tests::examined_name_bytes_clamp_to_the_name_table", False, 1),
    ("M46", "src/exports.rs",
     "        object::File::Elf32(object) => tables!(object).min(mmap_len),\n        object::File::Elf64(object) => tables!(object).min(mmap_len),",
     "        object::File::Elf32(object) => tables!(object),\n        object::File::Elf64(object) => tables!(object),",
     "lib", "mapped::tests::table_charge_clamps_to_the_mapped_length", False, 1),
    ("M47", "src/exports.rs",
     "                if entry.tag != object::elf::DT_NEEDED {",
     "                if entry.tag == object::elf::DT_NEEDED {",
     "lib", "mapped::tests::needed_libraries_follow_dynamic_order_and_empty_static", False, 1),
    ("M48", "src/exports.rs",
     ".map_err(|_| ElfError::InvalidNeededString)?;",
     ".map_err(|_| ElfError::InvalidDynamicTable)?;",
     "lib", "mapped::tests::corrupt_dynamic_strings_refuse_with_named_errors", False, 1),
    ("M49", "src/exports.rs",
     ".map_err(|_| ElfError::NeededNotUtf8)?;",
     ".map_err(|_| ElfError::InvalidNeededString)?;",
     "lib", "mapped::tests::corrupt_dynamic_strings_refuse_with_named_errors", False, 1),
    ("M50", "src/exports.rs",
     "            return Ok(needed);",
     "            return Err(ElfError::InvalidDynamicTable);",
     "lib", "mapped::tests::needed_libraries_follow_dynamic_order_and_empty_static", False, 1),
    ("M51", "src/snapshot.rs",
     "        let interpreter = interpreter(&object)?;\n        let executable_ranges = validated_segment_ranges(&object, data.len() as u64)?;",
     "        let executable_ranges = validated_segment_ranges(&object, data.len() as u64)?;\n        let interpreter = interpreter(&object)?;",
     "lib", "snapshot::tests::constructor_keeps_interpreter_first_error_precedence", False, 1),
    ("M52", "src/snapshot.rs",
     "                Some(previous) if previous == fact => {}",
     "                Some(previous) if previous != fact => {}",
     "lib", "snapshot::tests::duplicate_definitions_refuse_unless_identical", False, 1),
    ("M52b", "src/snapshot.rs",
     "                Some(previous) if previous == address => {}",
     "                Some(previous) if previous != address => {}",
     "differential_recorded", "r5_loader_state_matches_recorded_outcomes", False, 1),
    ("M53a", "src/snapshot.rs",
     "            if symbol.name() != Ok(name) || !symbol.is_definition() {\n                continue;\n            }\n            let Some(file_offset) = file_offset(&object, symbol.address()) else {",
     "            if symbol.name() != Ok(name) {\n                continue;\n            }\n            let Some(file_offset) = file_offset(&object, symbol.address()) else {",
     "lib", "classify::tests::presence_bit_ignores_symbol_type_and_wanted", False, 1),
    ("M53b", "src/snapshot.rs",
     "            if symbol.name() != Ok(name) || !symbol.is_definition() {\n                continue;\n            }\n            let address = symbol.address();",
     "            if symbol.name() != Ok(name) {\n                continue;\n            }\n            let address = symbol.address();",
     "lib", "classify::tests::presence_bit_ignores_symbol_type_and_wanted", False, 1),
    ("M54", "src/snapshot.rs",
     "            if !load_memory_contains(&object, address, end) {",
     "            if load_memory_contains(&object, address, end) {",
     "lib", "snapshot::tests::virtual_symbol_accepts_bss_but_requires_a_complete_span", False, 1),
    ("M55", "src/snapshot.rs",
     "            let end = address\n                .checked_add(size)\n                .ok_or_else(|| ElfError::SymbolRangeOverflow {\n                    name: name.to_string(),\n                })?;",
     "            let end = address.wrapping_add(size);",
     "lib", "snapshot::tests::virtual_symbol_accepts_bss_but_requires_a_complete_span", False, 1),
    ("M56", "src/snapshot.rs",
     "            .any(|(start, end)| *start <= offset && offset < *end)",
     "            .any(|(start, end)| *start <= offset && offset <= *end)",
     "lib", "snapshot::tests::executable_ranges_exclude_their_end", False, 1),
    ("M58", "src/snapshot.rs",
     "            ElfAbi::Lp64 => 24,",
     "            ElfAbi::Lp64 => 23,",
     "lib", "snapshot::tests::loader_state_address_proves_r_debug", False, 1),
    ("M59", "src/snapshot.rs",
     "            ElfAbi::Ilp32 => 12,",
     "            ElfAbi::Ilp32 => 11,",
     "lib", "snapshot::tests::loader_state_address_uses_the_ilp32_layout", False, 1),
    ("M60", "src/snapshot.rs",
     '        self.defined_symbol_virtual_address("_r_debug", offset + 4)?',
     '        self.defined_symbol_virtual_address("_r_debug", offset + 5)?',
     "lib", "snapshot::tests::loader_state_size_is_exact_at_the_segment_end", False, 1),
    ("M61a", "src/mapped.rs",
     "    if file_len > max_mapped_bytes {",
     "    if file_len >= max_mapped_bytes {",
     "lib", "mapped::tests::bounded_mapping_refuses_past_the_reservation", False, 1),
    ("M61b", "src/mapped.rs",
     "    if len > max_mapped_bytes {",
     "    if len >= max_mapped_bytes {",
     "lib", "mapped::tests::raw_scan_bounded_matches_the_snapshot_facts", False, 1),
    ("M63a", "src/mapped.rs",
     "        return Err(ElfError::MappedBoundExceeded {\n            len,\n            max: max_mapped_bytes,\n        });",
     '        return Err(ElfError::Read {\n            detail: format!(\n                "file length {len} exceeds reserved mapped-byte bound {max_mapped_bytes}"\n            ),\n        });',
     "lib", "mapped::tests::bounded_mapping_refuses_past_the_reservation", False, 1),
    ("M63b", "src/mapped.rs",
     """        return Err(ElfError::Read {
            detail: format!(
                "file length {file_len} exceeds reserved mapped-byte bound {max_mapped_bytes}"
            ),
        });""",
     """        return Err(ElfError::MappedBoundExceeded {
            len: file_len,
            max: max_mapped_bytes,
        });""",
     "lib", "mapped::tests::bounded_mapping_refuses_past_the_reservation", False, 1),
    ("M65a", "src/mapped.rs",
     "    Ok((abi, exports, export_table_bytes(&object, mmap.len() as u64)))",
     "    Ok((abi, exports, 0))",
     "lib", "mapped::tests::demand_paged_exports_agree_with_the_snapshot", False, 1),
    ("M65b", "src/exports.rs",
     "        structural_bytes: export_table_bytes(&object, data.len() as u64)",
     "        structural_bytes: 0u64",
     "differential_manifest", "d3_snapshot_queries_agree", False, 1),
    ("M111", "src/mapped.rs",
     "    raw_scan_facts_from_bytes(&bytes, wanted, presence)",
     "    raw_scan_facts_from_bytes(&bytes, wanted, &[])",
     "differential_manifest", "d4_mapped_entries_agree", False, 1),
    ("M112", "src/classify.rs",
     "        crate::exports::exports_matching_in_object(&self.object, wanted, presence)",
     "        crate::exports::exports_matching_in_object(&self.object, wanted, &[])",
     "differential_manifest", "d6_inspection_facts_match_validated_object", False, 1),
    ("M113", "src/snapshot.rs",
     "        raw_scan_facts_from_bytes(&self.data, wanted, presence)",
     "        raw_scan_facts_from_bytes(&self.data, wanted, &[])",
     "differential_manifest", "d3_snapshot_queries_agree", False, 1),
    ("M66", "src/needed.rs",
     "        *self.charge = self.charge.saturating_add(len as u64);",
     "        *self.charge = self.charge.wrapping_add(len as u64);",
     "differential_recorded", "r1_needed_matches_recorded_outcomes", False, 1),
    ("M67", "src/needed.rs",
     "        if *self.charge > self.limits.max_analysis_bytes {",
     "        if *self.charge >= self.limits.max_analysis_bytes {",
     "lib", "needed::tests::budgets_void_before_the_read", False, 1),
    ("M68", "src/needed.rs",
     "        if self.capture_base.saturating_add(*self.charge) > self.limits.max_capture_bytes {",
     "        if self.capture_base.saturating_add(*self.charge) >= self.limits.max_capture_bytes {",
     "lib", "needed::tests::strtab_edges_are_exact", False, 1),
    ("M70", "src/needed.rs",
     "    if phnum == 0xffff {",
     "    if phnum == 0xfffe {",
     "differential_recorded", "r1_needed_matches_recorded_outcomes", False, 1),
    ("M71", "src/needed.rs",
     "    if phentsize < min_entsize {",
     "    if phentsize <= min_entsize {",
     "differential_recorded", "r1_needed_matches_recorded_outcomes", False, 1),
    ("M72", "src/needed.rs",
     "        if p_type == 1 {",
     "        if p_type == 7 {",
     "differential_recorded", "r1_needed_matches_recorded_outcomes", False, 1),
    ("M73", "src/needed.rs",
     "        } else if p_type == 2 && dynamic.is_none() {",
     "        } else if p_type == 2 {",
     "lib", "needed::tests::first_dynamic_wins_and_null_terminates", False, 1),
    ("M74", "src/needed.rs",
     "    if dyn_filesz % entsize != 0 {",
     "    if dyn_filesz % entsize == 0 {",
     "differential_recorded", "r1_needed_matches_recorded_outcomes", False, 1),
    ("M75", "src/needed.rs",
     "            0 => break,",
     "            0 => {}",
     "lib", "needed::tests::first_dynamic_wins_and_null_terminates", False, 1),
    ("M76", "src/needed.rs",
     "            14 => soname_off = soname_off.or(Some(val)),",
     "            14 => soname_off = Some(val),",
     "lib", "needed::tests::first_dynamic_wins_and_null_terminates", False, 1),
    ("M77", "src/needed.rs",
     "    if needed_offs.is_empty() && soname_off.is_none() {",
     "    if false {",
     "lib", "needed::tests::static_shapes_are_honestly_empty", False, 1),
    ("M79", "src/needed.rs",
     "    if strtab_end > load_end {",
     "    if strtab_end >= load_end {",
     "lib", "needed::tests::strtab_edges_are_exact", False, 1),
    ("M81", "src/needed.rs",
     "    if end > max_name_bytes {",
     "    if end >= max_name_bytes {",
     "lib", "needed::tests::name_length_boundary_is_255", False, 1),
    ("M82", "src/needed.rs",
     """        *self.charge = self.charge.saturating_add(len as u64);
        if *self.charge > self.limits.max_analysis_bytes {
            return Err(NeededError::OverBudget);
        }
        if self.capture_base.saturating_add(*self.charge) > self.limits.max_capture_bytes {
            return Err(NeededError::OverBudget);
        }
        let mut buf = vec![0u8; len];
        self.file
            .read_exact_at(&mut buf, offset)
            .map_err(|_| NeededError::Malformed)?;
        Ok(buf)""",
     """        let mut buf = vec![0u8; len];
        self.file
            .read_exact_at(&mut buf, offset)
            .map_err(|_| NeededError::Malformed)?;
        *self.charge = self.charge.saturating_add(len as u64);
        if *self.charge > self.limits.max_analysis_bytes {
            return Err(NeededError::OverBudget);
        }
        if self.capture_base.saturating_add(*self.charge) > self.limits.max_capture_bytes {
            return Err(NeededError::OverBudget);
        }
        Ok(buf)""",
     "lib", "needed::tests::malformed_inputs_refuse_with_charge_kept", False, 1),
    ("M83", "src/interp.rs",
     "        1 => (ElfAbi::Ilp32, 52, 32, 3),\n        2 => (ElfAbi::Lp64, 64, 56, 62),",
     "        1 => (ElfAbi::Lp64, 64, 56, 62),\n        2 => (ElfAbi::Ilp32, 52, 32, 3),",
     "lib", "interp::tests::reads_the_absolute_interp_path_and_abi", False, 1),
    ("M84", "src/interp.rs",
     "        _ => return Err(ElfError::RetainedUnsupportedClass),",
     "        _ => (ElfAbi::Lp64, 64, 56, 62),",
     "lib", "interp::tests::structural_gates_refuse_with_named_errors", False, 1),
    ("M85", "src/interp.rs",
     "        || !matches!(le_u16(&header[16..18]), 2 | 3)",
     "        || !matches!(le_u16(&header[16..18]), 2)",
     "lib", "interp::tests::structural_gates_refuse_with_named_errors", False, 1),
    ("M86", "src/interp.rs",
     "        || le_u16(&header[18..20]) != machine",
     "        || le_u16(&header[18..20]) == machine",
     "lib", "interp::tests::structural_gates_refuse_with_named_errors", False, 1),
    ("M87a", "src/interp.rs",
     "    if le_u16(&header[ehsize_at..ehsize_at + 2]) as usize != header_bytes",
     "    if le_u16(&header[ehsize_at..ehsize_at + 2]) as usize == header_bytes",
     "lib", "interp::tests::structural_gates_refuse_with_named_errors", False, 1),
    ("M87b", "src/interp.rs",
     "        || le_u16(&header[phentsize_at..phentsize_at + 2]) as usize != program_bytes",
     "        || le_u16(&header[phentsize_at..phentsize_at + 2]) as usize == program_bytes",
     "lib", "interp::tests::structural_gates_refuse_with_named_errors", False, 1),
    ("M88", "src/interp.rs",
     "    if count == 0 || count == 0xffff {",
     "    if count == 0 {",
     "lib", "interp::tests::structural_gates_refuse_with_named_errors", False, 1),
    ("M89", "src/interp.rs",
     "        .filter(|length| *length <= MAX_PROGRAM_HEADER_TABLE_BYTES)",
     "        .filter(|length| *length <= MAX_PROGRAM_HEADER_TABLE_BYTES / 2)",
     "lib", "interp::tests::program_table_cap_is_64kib", False, 1),
    ("M90a", "src/interp.rs",
     "    table_offset\n        .checked_add(table_len as u64)\n        .filter(|end| *end <= size)",
     "    table_offset\n        .checked_add(table_len as u64)\n        .filter(|end| *end < size)",
     "lib", "interp::tests::table_end_at_size_admits", False, 1),
    ("M90b", "src/interp.rs",
     "        offset\n            .checked_add(length as u64)\n            .filter(|end| *end <= size)",
     "        offset\n            .checked_add(length as u64)\n            .filter(|end| *end < size)",
     "lib", "interp::tests::interp_end_at_size_admits", False, 1),
    ("M91", "src/interp.rs",
     "        if !(2..=MAX_INTERPRETER_BYTES).contains(&length) {",
     "        if !(1..=MAX_INTERPRETER_BYTES).contains(&length) {",
     "lib", "interp::tests::interp_length_window_is_2_to_4096", False, 1),
    ("M92", "src/interp.rs",
     "        if !(2..=MAX_INTERPRETER_BYTES).contains(&length) {",
     "        if !(2..=MAX_INTERPRETER_BYTES - 1).contains(&length) {",
     "lib", "interp::tests::interp_length_window_is_2_to_4096", False, 1),
    ("M93", "src/interp.rs",
     "        if path.is_empty() || path.contains(&0) || path[0] != b'/' {",
     "        if path.is_empty() || path.contains(&0) {",
     "lib", "interp::tests::interp_path_must_be_absolute_terminated_and_flat", False, 1),
    ("M94", "src/interp.rs",
     "        if path.is_empty() || path.contains(&0) || path[0] != b'/' {",
     "        if path.is_empty() || path[0] != b'/' {",
     "lib", "interp::tests::interp_path_must_be_absolute_terminated_and_flat", False, 1),
    ("M95", "src/interp.rs",
     "        if interpreter.is_some() {\n            return Err(ElfError::RetainedMultipleInterp);\n        }\n",
     "",
     "lib", "interp::tests::two_interps_and_out_of_bounds_spans_refuse", False, 1),
    ("M96", "src/interp.rs",
     "        if read == 0 {\n            return Err(ElfError::BoundedPreadShort);\n        }",
     "        if read == 0 {\n            return Ok(());\n        }",
     "lib", "interp::tests::two_interps_and_out_of_bounds_spans_refuse", False, 1),
    ("M98", "src/strtab.rs",
     "    if e_type == 1 || e_type == 4 {",
     "    if e_type == 1 {",
     "lib", "strtab::tests::relocatable_core_and_dynamic_less_are_certain_negatives", False, 1),
    ("M99", "src/strtab.rs",
     "    if phentsize < PHDR_64 || phnum == 0 || phnum > MAX_PHNUM {",
     "    if phentsize <= PHDR_64 || phnum == 0 || phnum > MAX_PHNUM {",
     "lib", "strtab::tests::hits_need_only_a_trailing_delimiter", False, 1),
    ("M100", "src/strtab.rs",
     "    if phentsize < PHDR_64 || phnum == 0 || phnum > MAX_PHNUM {",
     "    if phentsize < PHDR_64 || phnum == 0 {",
     "lib", "strtab::tests::oversized_tables_refuse_before_reading", False, 1),
    ("M101", "src/strtab.rs",
     "    if dyn_size as usize > MAX_DYNAMIC * DYNAMIC_ENTRY {",
     "    if dyn_size as usize > MAX_DYNAMIC * DYNAMIC_ENTRY * 100 {",
     "lib", "strtab::tests::oversized_tables_refuse_before_reading", False, 1),
    ("M102", "src/strtab.rs",
     "        if tag == 0 {\n            break;\n        }\n",
     "",
     "lib", "strtab::tests::dynamic_null_terminates_the_tag_scan", False, 1),
    ("M103", "src/strtab.rs",
     "    if strsz == 0 || strsz as usize > MAX_STRTAB {",
     "    if strsz as usize > MAX_STRTAB {",
     "lib", "strtab::tests::every_parse_doubt_falls_through", False, 1),
    ("M104", "src/strtab.rs",
     "    if strsz == 0 || strsz as usize > MAX_STRTAB {",
     "    if strsz == 0 || strsz as usize >= MAX_STRTAB {",
     "lib", "strtab::tests::every_parse_doubt_falls_through", False, 1),
    ("M105", "src/strtab.rs",
     "                    None | Some(0) | Some(b'@') => return Ok(true),",
     "                    None | Some(0) => return Ok(true),",
     "lib", "strtab::tests::hits_need_only_a_trailing_delimiter", False, 1),
    ("M106", "src/strtab.rs",
     "                    None | Some(0) | Some(b'@') => return Ok(true),",
     "                    Some(0) | Some(b'@') => return Ok(true),",
     "lib", "strtab::tests::hits_need_only_a_trailing_delimiter", False, 1),
    ("M107", "src/strtab.rs",
     "        if name.is_empty() {\n            continue;\n        }\n",
     "",
     "lib", "strtab::tests::empty_names_never_match_and_type_rules_first", False, 1),
    ("M108", "src/strtab.rs",
     """    // Relocatable objects and core dumps can never be loaded as a
    // provider: certain negatives.
    let e_type = half(0x10);
    if e_type == 1 || e_type == 4 {
        return Ok(false);
    }
    let (phoff, phentsize, phnum) = (word(0x20), half(0x36), half(0x38));
    if phentsize < PHDR_64 || phnum == 0 || phnum > MAX_PHNUM {
        return Ok(true);
    }""",
     """    let (phoff, phentsize, phnum) = (word(0x20), half(0x36), half(0x38));
    if phentsize < PHDR_64 || phnum == 0 || phnum > MAX_PHNUM {
        return Ok(true);
    }
    // Relocatable objects and core dumps can never be loaded as a
    // provider: certain negatives.
    let e_type = half(0x10);
    if e_type == 1 || e_type == 4 {
        return Ok(false);
    }""",
     "lib", "strtab::tests::empty_names_never_match_and_type_rules_first", False, 1),
    ("M109", "src/error.rs",
     "            ElfError::ProgramTableTooBig { .. }\n",
     "",
     "lib", "error::tests::refusal_predicates_match_legacy_prefixes", False, 1),
    ("M110", "src/error.rs",
     "        self.is_table_cap() || self.is_format_refusal()",
     "        self.is_table_cap() && self.is_format_refusal()",
     "lib", "error::tests::refusal_predicates_match_legacy_prefixes", False, 1),
    # Fix round 1: shared little-endian readers (bytes.rs).
    ("M114", "src/bytes.rs",
     "    u16::from_le_bytes(bytes.try_into().expect(\"a two-byte ELF field\"))",
     "    u16::from_be_bytes(bytes.try_into().expect(\"a two-byte ELF field\"))",
     "lib", "bytes::tests::decodes_little_endian_fields", False, 1),
    ("M115", "src/bytes.rs",
     "    u32::from_le_bytes(bytes.try_into().expect(\"a four-byte ELF field\"))",
     "    u32::from_be_bytes(bytes.try_into().expect(\"a four-byte ELF field\"))",
     "lib", "bytes::tests::decodes_little_endian_fields", False, 1),
    ("M116", "src/bytes.rs",
     "    u64::from_le_bytes(bytes.try_into().expect(\"an eight-byte ELF field\"))",
     "    u64::from_be_bytes(bytes.try_into().expect(\"an eight-byte ELF field\"))",
     "lib", "bytes::tests::decodes_little_endian_fields", False, 1),
    ("M117", "src/bytes.rs",
     "    u16::from_le_bytes(bytes.try_into().expect(\"a two-byte ELF field\"))",
     "    u16::from_le_bytes(bytes.try_into().expect(\"a 2-byte ELF field\"))",
     "lib", "bytes::tests::short_slices_panic_loudly_u16", False, 1),
    # Fix round 1: the acquired-table layout probe (layout.rs).
    ("M118", "src/layout.rs",
     "        (1, 3) => Ok(ElfAbi::Ilp32),",
     "        (1, 3) => Ok(ElfAbi::Lp64),",
     "lib", "layout::tests::classifies_both_conventional_pairs", False, 1),
    ("M119", "src/layout.rs",
     "        (2, 62) => Ok(ElfAbi::Lp64),",
     "        (2, 62) => Ok(ElfAbi::Ilp32),",
     "lib", "layout::tests::classifies_both_conventional_pairs", False, 1),
    ("M120", "src/layout.rs",
     "    if header.len() < 20 {",
     "    if header.len() < 19 {",
     "lib", "layout::tests::refuses_each_defect_with_its_reason", False, 1),
    ("M121", "src/layout.rs",
     "    if &header[..4] != b\"\\x7fELF\" {",
     "    if &header[..4] == b\"\\x7fELF\" {",
     "lib", "layout::tests::refuses_each_defect_with_its_reason", False, 1),
    ("M122", "src/layout.rs",
     "    if header[5] != 1 {",
     "    if header[5] == 1 {",
     "lib", "layout::tests::refuses_each_defect_with_its_reason", False, 1),
    ("M123", "src/layout.rs",
     "    if header[6] != 1 {",
     "    if header[6] == 1 {",
     "lib", "layout::tests::refuses_each_defect_with_its_reason", False, 1),
    ("M124", "src/layout.rs",
     "        (1, 3) => Ok(ElfAbi::Ilp32),",
     "        (1, 4) => Ok(ElfAbi::Ilp32),",
     "lib", "layout::tests::classifies_both_conventional_pairs", False, 1),
    ("M125", "src/layout.rs",
     "        (2, 62) => Ok(ElfAbi::Lp64),",
     "        (2, 63) => Ok(ElfAbi::Lp64),",
     "lib", "layout::tests::classifies_both_conventional_pairs", False, 1),
    ("M126", "src/layout.rs",
     "            LayoutError::Short => \"header shorter than 20 bytes\",",
     "            LayoutError::Short => \"header shorter than 19 bytes\",",
     "lib", "layout::tests::reasons_are_stable_text", False, 1),
    # Same Lp64/Ilp32 swap as M119, killed through the r6 recorded
    # replay instead of the unit table (proves the corpus linkage).
    ("M127", "src/layout.rs",
     "        (2, 62) => Ok(ElfAbi::Lp64),",
     "        (2, 62) => Ok(ElfAbi::Ilp32),",
     "differential_recorded", "r6_layout_matches_recorded_outcomes", False, 1),
]


def run(cmd, env, timeout=300):
    try:
        proc = subprocess.run(
            cmd, cwd=CRATE, env=env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=timeout)
        return proc.returncode
    except subprocess.TimeoutExpired:
        return 124


def main(argv):
    only = None
    if "--list" in argv:
        for mutant in MUTANTS:
            print(mutant[0], mutant[1], mutant[4] + "::" + mutant[5])
        return 0
    if "--check" in argv:
        failed = False
        for (mid, rel, old, _new, _target, _test, replace_all, occurrence) in MUTANTS:
            path = os.path.join(CRATE, rel)
            with open(path, encoding="utf-8") as handle:
                found = handle.read().count(old)
            if replace_all or occurrence != 1:
                ok = found >= 1
            else:
                ok = found == 1
            print(f"{mid} {'OK' if ok else 'MISS'} ({rel} x{found})")
            failed = failed or not ok
        return 1 if failed else 0
    if "--only" in argv:
        only = set(argv[argv.index("--only") + 1].split(","))
    env = dict(os.environ)
    env["P11_LOCK_REMOTE_TEST"] = "0"
    env["P11_LOCK_REMOTE_ITEST"] = "0"
    if not env.get("TMPDIR"):
        print("mutation-sweep: TMPDIR must be set", file=sys.stderr)
        return 2
    import hashlib

    crate_tag = hashlib.sha256(CRATE.encode()).hexdigest()[:16]
    lock_path = os.path.join(
        env.get("TMPDIR", "/tmp"), f"scopekit-elf-mutation-sweep-{crate_tag}.lock"
    )
    lock_file = open(lock_path, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("mutation-sweep: another sweep holds the lock; aborting", file=sys.stderr)
        return 2
    base = [P11_LOCK, "cargo", "test", "-p", "scopekit-elf", "--offline"]
    print("mutation-sweep: baseline ...", flush=True)
    if run(base, env, timeout=900) != 0:
        print("mutation-sweep: baseline is not green; aborting", file=sys.stderr)
        return 2
    print(f"mutation-sweep: baseline green; sweeping {len(MUTANTS)} mutants")
    survived = []
    for (mid, rel, old, new, target, test, replace_all, occurrence) in MUTANTS:
        if only is not None and mid not in only:
            continue
        path = os.path.join(CRATE, rel)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        found = text.count(old)
        if replace_all:
            assert found >= 1, f"{mid}: pattern not found"
            patched = text.replace(old, new)
        elif occurrence != 1:
            # nth-occurrence patch: split and rejoin around matches
            parts = text.split(old)
            assert len(parts) - 1 >= occurrence, f"{mid}: occurrence missing"
            head = old.join(parts[:occurrence])
            tail = old.join(parts[occurrence:])
            patched = head + new + tail
        else:
            assert found == 1, f"{mid}: pattern occurs {found}x, want 1"
            patched = text.replace(old, new, 1)
        backup = path + ".mutbak"
        CURRENT.append((backup, path))
        os.rename(path, backup)
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(patched)
            if target == "lib":
                cmd = base + ["--lib", test, "--", "--exact", "--nocapture"]
            else:
                cmd = base + ["--test", target, test, "--", "--exact", "--nocapture"]
            code = run(cmd, env)
            status = "KILLED" if code != 0 else "SURVIVED"
            print(f"{mid} {status} ({target}::{test})", flush=True)
            if code == 0:
                survived.append(mid)
        finally:
            if CURRENT and CURRENT[-1] == (backup, path):
                CURRENT.pop()
                _restore(backup, path)
    if survived:
        print(f"mutation-sweep: SURVIVED: {' '.join(survived)}", file=sys.stderr)
        return 1
    print("mutation-sweep: all mutants killed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
