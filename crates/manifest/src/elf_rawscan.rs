//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Raw-scan facts from bytes, ranged reads, or one bounded
//! positional pass: the exports witness plus the structural
//! metadata the memory scan excludes. [`crate::elf`] re-exports the
//! entries so callers keep their paths.
use std::os::unix::fs::FileExt as _;

use crate::elf::{
    DUPLICATE_FLOOD_REFUSAL, MAX_BOUNDED_PROOF_BYTES, MAX_SECTION_TABLE_BYTES, RawScanElfFacts,
    exports_proof_within_prefix, found_exports_resolve_within_prefix,
};
use crate::elf_exports::{export_table_bytes, exports_matching_in_object};
use crate::elf_hash::HashWorkBudget;
use crate::elf_snapshot::classified_validated_object;
use crate::elf_tables::{
    elf_header_layout, intersect_raw_metadata_ranges, merge_raw_metadata_ranges,
    parse_raw_scan_shdrs, raw_scan_spans_within, raw_scan_spans_within_prefix,
    subtract_raw_zero_fill_projections,
};
use crate::io_capped::loop_read_capped_at;
use object::elf;
use object::read::elf::{FileHeader as _, ProgramHeader as _, SectionHeader as _};

/// Whether the raw-scan tables provably extend past `retention`
/// bytes, from positioned header reads alone (64 bytes plus the
/// section table, at most 1 MiB): the zero-read decline gate for
/// files already past the retention. Lenient by design — any doubt
/// (short reads, corrupt headers, over-cap tables, I/O errors)
/// returns false and the retention read decides precisely, so
/// corrupt files still refuse with their gate reasons, never with
/// the retention decline.
fn raw_scan_tables_past_retention(file: &std::fs::File, retention: u64) -> bool {
    fn loop_read(file: &std::fs::File, buf: &mut [u8], offset: u64) -> Option<usize> {
        let (done, error) = loop_read_capped_at(buf, offset, |slot, at| file.read_at(slot, at));
        if error.is_some() { None } else { Some(done) }
    }
    let mut header = [0u8; 64];
    if loop_read(file, &mut header, 0) != Some(64) {
        return false;
    }
    let class = header[4];
    let Some(layout) = elf_header_layout(class) else {
        return false;
    };
    let word = |at: usize, n: usize| -> Option<u64> {
        let slice = header.get(at..at + n)?;
        let mut padded = [0u8; 8];
        padded[..n].copy_from_slice(slice);
        Some(u64::from_le_bytes(padded))
    };
    let (Some(shoff), Some(shentsize), Some(e_shnum)) = (
        word(layout.o_shoff, layout.w_size),
        word(layout.o_shentsize, 2),
        word(layout.o_shnum, 2),
    ) else {
        return false;
    };
    if shentsize as usize != layout.shdr {
        return false;
    }
    let mut shnum = e_shnum as usize;
    if shnum == 0 {
        if shoff == 0 {
            return false;
        }
        // Extended count in section 0's size, from the fetched bytes.
        let mut first = vec![0u8; layout.shdr];
        if loop_read(file, &mut first, shoff) != Some(layout.shdr) {
            return false;
        }
        let size = first
            .get(layout.o_size..layout.o_size + layout.w_size)
            .map(|slice| {
                let mut padded = [0u8; 8];
                padded[..layout.w_size].copy_from_slice(slice);
                u64::from_le_bytes(padded)
            });
        let Some(size) = size else {
            return false;
        };
        let Ok(size) = usize::try_from(size) else {
            return false;
        };
        shnum = size;
    }
    let table_len = (shnum as u64).saturating_mul(layout.shdr as u64);
    if table_len > MAX_SECTION_TABLE_BYTES {
        return false;
    }
    let Ok(table_len) = usize::try_from(table_len) else {
        return false;
    };
    // Empty table: sectionless enough — the retention decides.
    if table_len == 0 {
        return false;
    }
    let mut table = vec![0u8; table_len];
    if loop_read(file, &mut table, shoff) != Some(table_len) {
        return false;
    }
    let Some(shdrs) = parse_raw_scan_shdrs(&table, layout.shdr, &layout) else {
        return false;
    };
    !raw_scan_spans_within(&shdrs, retention)
}

/// `raw_scan_facts_from_bytes` with the GOT name windows read
/// through `names_at` (file offset, length) instead of sliced from
/// `data`: the past-retention path, where the name table may lie
/// past the retained prefix. Same verdicts: each window is nine
/// fixed bytes, and a short read matches nothing, exactly like a
/// short slice.
pub(crate) fn raw_scan_facts_from_bytes_with_names(
    data: &[u8],
    wanted: &[&str],
    names_at: Option<&mut dyn FnMut(u64, usize) -> Option<Vec<u8>>>,
) -> Result<RawScanElfFacts, String> {
    raw_scan_facts_from_bytes_with_names_budget(
        data,
        wanted,
        names_at,
        &mut HashWorkBudget::per_open(),
    )
}

/// [`raw_scan_facts_from_bytes_with_names`] over a caller-owned
/// account: when the ranged fast path declined, its proof spend
/// already drew on this account, so the fallback shares the one
/// per-open allowance instead of minting a second.
pub(crate) fn raw_scan_facts_from_bytes_with_names_budget(
    data: &[u8],
    wanted: &[&str],
    names_at: Option<&mut dyn FnMut(u64, usize) -> Option<Vec<u8>>>,
    budget: &mut HashWorkBudget,
) -> Result<RawScanElfFacts, String> {
    let (object, abi, _) = classified_validated_object(data)?;
    let mut ranges = Vec::new();
    let mut work_units = 0u64;
    macro_rules! collect {
        ($elf:expr) => {{
            let elf = $elf;
            let endian = elf.endian();
            let sections = elf.elf_section_table();
            let programs = elf.elf_program_headers();
            work_units = work_units.saturating_add((sections.len() + programs.len()) as u64);
            let mut by_bias = std::collections::BTreeMap::new();
            let mut loaded_file = Vec::new();
            let mut zero_fill = Vec::new();
            for segment in programs {
                if segment.p_type(endian) != elf::PT_LOAD {
                    continue;
                }
                let (offset, size) = segment.file_range(endian);
                let address: u64 = segment.p_vaddr(endian).into();
                let memory_size: u64 = segment.p_memsz(endian).into();
                // classified_validated_object already checked every LOAD's
                // file/virtual arithmetic and actual file extent.
                let end = offset + size;
                if offset < end {
                    let bias = i128::from(address) - i128::from(offset);
                    let (loads, _) = by_bias
                        .entry(bias)
                        .or_insert_with(|| (Vec::new(), Vec::new()));
                    loads.push((offset, end));
                    loaded_file.push((offset, end));
                }
                if memory_size > size {
                    // A file-named VMA can include the loader-zeroed tail.
                    // Its projected offsets cannot prove metadata ownership,
                    // even if another LOAD really contains metadata there.
                    // memsz removes authority only; it never extends filesz.
                    zero_fill.push((end, offset.saturating_add(memory_size)));
                }
            }
            let index_work = u64::from((by_bias.len() as u64).max(1).ilog2()) + 1;
            work_units = work_units
                .saturating_add((sections.len() as u64).saturating_mul(index_work))
                .saturating_add((programs.len() as u64).saturating_mul(index_work));
            // The existing parser handles ELF32/64 and extended indexes.
            // Only exact GOT names need strings, and each check examines
            // at most nine bytes rather than searching an unbounded name —
            // so the charge below counts examined bytes, never the whole
            // name table (a 2 GiB sparse `.shstrtab` costs bytes, and a
            // later real object still scans in the same pass).
            let (shstrtab_off, names) = elf
                .elf_header()
                .section_strings_index(endian, elf.data())
                .ok()
                .and_then(|index| sections.section(index).ok())
                .and_then(|section| {
                    section
                        .file_range(endian)
                        .map(|(off, _)| (off, section.data(endian, elf.data()).unwrap_or(&[])))
                })
                .unwrap_or((0, &[]));
            // Past the retention the name table itself may lie past the
            // retained prefix while every examined window sits at a
            // known file offset: read those nine bytes positioned
            // instead of slicing them. Same verdicts either way (a
            // short read matches nothing, exactly like a short
            // slice), and the charge counts exactly what moved.
            let mut names_at = names_at;
            let mut positioned_moved = 0u64;
            let mut got_name_at = |sh_name: u32| -> bool {
                if let Some(read) = names_at.as_mut() {
                    let off = match shstrtab_off.checked_add(sh_name as u64) {
                        Some(off) => off,
                        None => return false,
                    };
                    match read(off, 9) {
                        Some(bytes) => {
                            positioned_moved = positioned_moved.saturating_add(bytes.len() as u64);
                            bytes.starts_with(b".got\0") || bytes.starts_with(b".got.plt\0")
                        }
                        None => false,
                    }
                } else {
                    names.get(sh_name as usize..).is_some_and(|name| {
                        name.starts_with(b".got\0") || name.starts_with(b".got.plt\0")
                    })
                }
            };
            let mut got_checks = 0u64;
            for section in sections.iter() {
                let flags: u64 = section.sh_flags(endian).into();
                if flags & u64::from(elf::SHF_ALLOC) == 0 {
                    continue;
                }
                let kind = section.sh_type(endian);
                if kind == elf::SHT_PROGBITS {
                    got_checks = got_checks.saturating_add(1);
                }
                let got = kind == elf::SHT_PROGBITS && got_name_at(section.sh_name(endian));
                let metadata = matches!(
                    kind,
                    elf::SHT_SYMTAB
                        | elf::SHT_STRTAB
                        | elf::SHT_RELA
                        | elf::SHT_HASH
                        | elf::SHT_DYNAMIC
                        | elf::SHT_NOTE
                        | elf::SHT_REL
                        | elf::SHT_DYNSYM
                        | elf::SHT_INIT_ARRAY
                        | elf::SHT_FINI_ARRAY
                        | elf::SHT_PREINIT_ARRAY
                        | elf::SHT_GROUP
                        | elf::SHT_SYMTAB_SHNDX
                        | elf::SHT_RELR
                        | elf::SHT_GNU_HASH
                        | elf::SHT_GNU_VERDEF
                        | elf::SHT_GNU_VERNEED
                        | elf::SHT_GNU_VERSYM
                );
                if !metadata && !got {
                    continue;
                }
                let address: u64 = section.sh_addr(endian).into();
                // File ranges alone are insufficient: section and LOAD must
                // agree on their virtual/file translation at every retained
                // byte, and only actual p_filesz bytes can be structural.
                if let Some((start, len)) = section.file_range(endian)
                    && let Some(end) = start.checked_add(len)
                    && address.checked_add(len).is_some()
                    && start < end
                    && end <= data.len() as u64
                    && let Some((_, metadata)) =
                        by_bias.get_mut(&(i128::from(address) - i128::from(start)))
                {
                    metadata.push((start, end));
                }
            }
            for (loads, metadata) in by_bias.values_mut() {
                merge_raw_metadata_ranges(loads, &mut work_units);
                merge_raw_metadata_ranges(metadata, &mut work_units);
                intersect_raw_metadata_ranges(metadata, loads, &mut ranges, &mut work_units);
            }
            merge_raw_metadata_ranges(&mut loaded_file, &mut work_units);
            // Headers remain structural even without a section table, but
            // only their actually loaded bytes exclude a raw observation.
            let mut headers = vec![(0, std::mem::size_of_val(elf.elf_header()) as u64)];
            let phoff: u64 = elf.elf_header().e_phoff(endian).into();
            let phbytes = std::mem::size_of_val(programs) as u64;
            if let Some(end) = phoff.checked_add(phbytes)
                && phoff < end
                && end <= data.len() as u64
            {
                headers.push((phoff, end));
            }
            merge_raw_metadata_ranges(&mut headers, &mut work_units);
            intersect_raw_metadata_ranges(&headers, &loaded_file, &mut ranges, &mut work_units);
            merge_raw_metadata_ranges(&mut ranges, &mut work_units);
            merge_raw_metadata_ranges(&mut zero_fill, &mut work_units);
            ranges = subtract_raw_zero_fill_projections(ranges, &zero_fill, &mut work_units);
            if names_at.is_some() {
                positioned_moved
            } else {
                got_checks.saturating_mul(9).min(names.len() as u64)
            }
        }};
    }
    let examined_names_bytes = match &object {
        object::File::Elf32(elf) => collect!(elf),
        object::File::Elf64(elf) => collect!(elf),
        _ => unreachable!("classified ELF"),
    };
    let walk = exports_matching_in_object(&object, wanted);
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    // The scan trusts these exports for attribution, so the bytes
    // arm proves like the inspection API when names are asked:
    // disagreeing views, or a found export no hash form resolves,
    // refuses with its named gap instead of clearing. With no names
    // wanted the call asks for metadata only (the exports answer is
    // vacuous), so the metadata flows; a witness fault stays a
    // sticky flag the scan consumes, exactly as before.
    // The hash proof's account, shared by the extent and resolution
    // halves below: its spend joins the charge, exactly like the
    // ranged arm, so the two arms mirror field for field.
    let hash_budget = budget;
    if !wanted.is_empty() {
        if !exports_proof_within_prefix(data, hash_budget) {
            return Err(if hash_budget.exhausted() {
                "raw-scan facts unproven: the hash-work budget was exhausted; exports are unproven"
                    .to_string()
            } else {
                "raw-scan facts unproven: the section and dynamic-segment views disagree; exports are unproven"
                    .to_string()
            });
        }
        let found: Vec<&str> = walk.exports.iter().map(|(name, _)| name.as_str()).collect();
        if !found_exports_resolve_within_prefix(data, &found, hash_budget) {
            return Err(if hash_budget.exhausted() {
                "raw-scan facts unproven: the hash-work budget was exhausted; exports are unproven"
                    .to_string()
            } else {
                "raw-scan facts unproven: a found export is not loader-resolvable through the loader's hash table; exports are unproven"
                    .to_string()
            });
        }
        if walk.uncovered {
            return Err(
                "raw-scan facts unproven: a wanted name matches a symbol outside the export whitelist; the miss is unproven"
                    .to_string(),
            );
        }
    }
    Ok(RawScanElfFacts {
        abi,
        exports: walk.exports,
        definition_exports: walk.definition_exports,
        getter_present: walk.getter_present,
        witness_fault: walk.witness_fault,
        excluded_anchor_ranges: ranges,
        // export_table_bytes already includes the ELF/program headers.
        structural_bytes: export_table_bytes(&object, data.len() as u64)
            .saturating_add(examined_names_bytes)
            .saturating_add(hash_budget.bytes_moved())
            .min(data.len() as u64),
        work_units: work_units.saturating_add(hash_budget.steps_spent()),
    })
}

/// Raw-scan facts from a bracketed ranged proof: the fast path of
/// [`read_raw_scan_facts_bounded`]. Mirrors
/// `raw_scan_facts_from_bytes` field for field — same anchor
/// ranges, exports walk, and charges — over the tables and hash
/// spend the proof holds. The caller only invokes it when
/// [`ranged_complete_for_raw_scan`](crate::ranged::ranged_complete_for_raw_scan)
/// holds, and any fetch failure declines to the contiguous
/// fallback, so verdicts agree with the contiguous path by
/// construction. Never a mapping and never a whole-file retention:
/// only the parsed tables move.
pub(crate) fn raw_scan_facts_from_ranged(
    proof: &crate::ranged::RangedProof,
    wanted: &[&str],
) -> Result<RawScanElfFacts, String> {
    let ranged = &proof.ranged;
    let mut ranges = Vec::new();
    let mut work_units = 0u64;
    work_units = work_units.saturating_add(ranged.sections.len() as u64 + ranged.phnum);
    let mut by_bias = std::collections::BTreeMap::new();
    let mut loaded_file = Vec::new();
    let mut zero_fill = Vec::new();
    for load in &ranged.loads {
        // The fetch already checked every LOAD's file/virtual
        // arithmetic and actual file extent, exactly what the
        // contiguous walk relies on from `classified_validated_object`.
        let end = load.offset + load.filesz;
        if load.offset < end {
            let bias = i128::from(load.vaddr) - i128::from(load.offset);
            let (loads, _) = by_bias
                .entry(bias)
                .or_insert_with(|| (Vec::new(), Vec::new()));
            loads.push((load.offset, end));
            loaded_file.push((load.offset, end));
        }
        if load.memsz > load.filesz {
            zero_fill.push((end, load.offset.saturating_add(load.memsz)));
        }
    }
    let index_work = u64::from((by_bias.len() as u64).max(1).ilog2()) + 1;
    work_units = work_units
        .saturating_add((ranged.sections.len() as u64).saturating_mul(index_work))
        .saturating_add(ranged.phnum.saturating_mul(index_work));
    // The fetched name table plays the contiguous `shstrtab` slice:
    // absent names match nothing, exactly like the empty slice, and
    // each check examines at most nine bytes.
    let names = ranged.shstrtab.as_slice();
    let mut got_checks = 0u64;
    for section in &ranged.sections {
        if section.flags & u64::from(elf::SHF_ALLOC) == 0 {
            continue;
        }
        let kind = section.section_type;
        if kind == elf::SHT_PROGBITS {
            got_checks = got_checks.saturating_add(1);
        }
        let got = kind == elf::SHT_PROGBITS
            && names
                .get(section.name as usize..)
                .is_some_and(|name| name.starts_with(b".got\0") || name.starts_with(b".got.plt\0"));
        let metadata = matches!(
            kind,
            elf::SHT_SYMTAB
                | elf::SHT_STRTAB
                | elf::SHT_RELA
                | elf::SHT_HASH
                | elf::SHT_DYNAMIC
                | elf::SHT_NOTE
                | elf::SHT_REL
                | elf::SHT_DYNSYM
                | elf::SHT_INIT_ARRAY
                | elf::SHT_FINI_ARRAY
                | elf::SHT_PREINIT_ARRAY
                | elf::SHT_GROUP
                | elf::SHT_SYMTAB_SHNDX
                | elf::SHT_RELR
                | elf::SHT_GNU_HASH
                | elf::SHT_GNU_VERDEF
                | elf::SHT_GNU_VERNEED
                | elf::SHT_GNU_VERSYM
        );
        if !metadata && !got {
            continue;
        }
        // A no-data section names no file bytes (the contiguous
        // `file_range` is `None` there).
        if kind == elf::SHT_NOBITS {
            continue;
        }
        let (start, len) = (section.offset, section.size);
        if let Some(end) = start.checked_add(len)
            && section.addr.checked_add(len).is_some()
            && start < end
            && end <= ranged.file_len
            && let Some((_, metadata)) =
                by_bias.get_mut(&(i128::from(section.addr) - i128::from(start)))
        {
            metadata.push((start, end));
        }
    }
    for (loads, metadata) in by_bias.values_mut() {
        merge_raw_metadata_ranges(loads, &mut work_units);
        merge_raw_metadata_ranges(metadata, &mut work_units);
        intersect_raw_metadata_ranges(metadata, loads, &mut ranges, &mut work_units);
    }
    merge_raw_metadata_ranges(&mut loaded_file, &mut work_units);
    let mut headers = vec![(0, ranged.ehdr_len)];
    if let Some(end) = ranged.phoff.checked_add(ranged.phdr_bytes)
        && ranged.phoff < end
        && end <= ranged.file_len
    {
        headers.push((ranged.phoff, end));
    }
    merge_raw_metadata_ranges(&mut headers, &mut work_units);
    intersect_raw_metadata_ranges(&headers, &loaded_file, &mut ranges, &mut work_units);
    merge_raw_metadata_ranges(&mut ranges, &mut work_units);
    merge_raw_metadata_ranges(&mut zero_fill, &mut work_units);
    ranges = subtract_raw_zero_fill_projections(ranges, &zero_fill, &mut work_units);
    let examined_names_bytes = got_checks.saturating_mul(9).min(names.len() as u64);
    let walk = crate::ranged::ranged_export_walk(ranged, wanted);
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    Ok(RawScanElfFacts {
        abi: ranged.abi,
        exports: walk.exports,
        definition_exports: walk.definition_exports,
        getter_present: walk.getter_present,
        witness_fault: walk.witness_fault,
        excluded_anchor_ranges: ranges,
        structural_bytes: ranged_export_table_bytes(ranged)
            .saturating_add(examined_names_bytes)
            .saturating_add(proof.hash_bytes)
            .min(ranged.file_len),
        work_units: work_units.saturating_add(proof.hash_steps),
    })
}

/// The [`export_table_bytes`] charge over fetched ranges: headers,
/// program and section tables, the dynamic-symbol table and its
/// linked strings, and the first `SHT_DYNAMIC` section — each only
/// when it parses exactly as the contiguous charge requires (whole
/// entries within the file, strings resolvable), else nothing.
fn ranged_export_table_bytes(ranged: &crate::ranged::RangedElf) -> u64 {
    let mut bytes = ranged.ehdr_len.saturating_add(ranged.phdr_bytes);
    if !ranged.sections.is_empty() {
        let shdr = if ranged.class64 { 64u64 } else { 40u64 };
        bytes = bytes.saturating_add((ranged.sections.len() as u64).saturating_mul(shdr));
    }
    bytes = bytes.saturating_add(ranged.dynsym_span.1);
    if let Some(dynsym_at) = ranged
        .sections
        .iter()
        .position(|section| section.section_type == elf::SHT_DYNSYM)
    {
        let link = ranged.sections[dynsym_at].link as usize;
        if link != 0
            && let Some(linked) = ranged.sections.get(link)
            && linked.section_type != elf::SHT_NOBITS
            && let Some(end) = linked.offset.checked_add(linked.size)
            && end <= ranged.file_len
        {
            bytes = bytes.saturating_add(linked.size);
        }
    }
    if let Some(dynamic_at) = ranged
        .sections
        .iter()
        .position(|section| section.section_type == elf::SHT_DYNAMIC)
    {
        let section = &ranged.sections[dynamic_at];
        let entry = if ranged.class64 { 16u64 } else { 8u64 };
        let strings_parse = section.link == 0
            || ranged
                .sections
                .get(section.link as usize)
                .is_some_and(|linked| {
                    linked.section_type == elf::SHT_STRTAB
                        && linked
                            .offset
                            .checked_add(linked.size)
                            .is_some_and(|end| end <= ranged.file_len)
                });
        if section.size.is_multiple_of(entry)
            && section
                .offset
                .checked_add(section.size)
                .is_some_and(|end| end <= ranged.file_len)
            && strings_parse
        {
            bytes = bytes.saturating_add(section.size);
        }
    }
    bytes
}

/// The raw-scan companion to `read_export_facts_bounded`, using the same
/// object parser and reservation bound. Existing export-only APIs are unchanged.
/// Never a mapping: the parsed tables are fetched ranged when they sit
/// whole in the fetch, else one capped positional read retains the file,
/// so a truncation landing mid-parse surfaces a catchable error, never
/// SIGBUS. Files whose tables extend past the retention decline with a
/// cacheable table-cap refusal (their anchors are unproven; the drain
/// still proves their exports), while a sparse file with small tables
/// parses complete from its tables — the trailing bytes are provably
/// irrelevant.
pub fn read_raw_scan_facts_bounded(
    file: &std::fs::File,
    wanted: &[&str],
    max_retained_bytes: u64,
) -> Result<RawScanElfFacts, String> {
    read_raw_scan_facts_bounded_with_reader(
        file,
        wanted,
        max_retained_bytes,
        |file, bytes, offset| file.read_at(bytes, offset),
    )
}

/// [`read_raw_scan_facts_bounded`] with an injectable positioned
/// reader: tests count the moved bytes and grow the file through
/// it; production reads the file. The counter sees the ranged
/// fetch and the retention read; the past-retention probe and the
/// positioned name windows read the file directly.
pub fn read_raw_scan_facts_bounded_with_reader(
    file: &std::fs::File,
    wanted: &[&str],
    max_retained_bytes: u64,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<RawScanElfFacts, String> {
    read_raw_scan_facts_bounded_with_reader_budget(
        file,
        wanted,
        max_retained_bytes,
        reader,
        &mut HashWorkBudget::per_open(),
    )
}

/// [`read_raw_scan_facts_bounded`] whose result carries the hash
/// proof's spend on every outcome: `(result, hash_bytes,
/// hash_steps)` — the bytes and chain steps the proof moved,
/// including on refusal and decline arms where no facts return.
/// Callers charging a pass budget debit these alongside their
/// pre-parse charge, so a hostile chain that refuses still costs
/// the pass exactly what it moved (the success-arm facts already
/// include the same spend; debit it once, on the arm taken).
pub fn read_raw_scan_facts_bounded_metered(
    file: &std::fs::File,
    wanted: &[&str],
    max_retained_bytes: u64,
) -> (Result<RawScanElfFacts, String>, u64, u64) {
    let mut budget = HashWorkBudget::per_open();
    let result = read_raw_scan_facts_bounded_with_reader_budget(
        file,
        wanted,
        max_retained_bytes,
        |file, bytes, offset| file.read_at(bytes, offset),
        &mut budget,
    );
    (result, budget.bytes_moved(), budget.steps_spent())
}

fn read_raw_scan_facts_bounded_with_reader_budget(
    file: &std::fs::File,
    wanted: &[&str],
    max_retained_bytes: u64,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    hash_budget: &mut HashWorkBudget,
) -> Result<RawScanElfFacts, String> {
    let len = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?
        .len();
    if len > max_retained_bytes {
        return Err(format!(
            "file length {len} exceeds reserved byte bound {max_retained_bytes}"
        ));
    }
    let retention = max_retained_bytes.min(MAX_BOUNDED_PROOF_BYTES);
    let decline =
        || format!("ELF tables are past the {retention}-byte retention; raw-scan anchors unproven");
    // A file already past the retention declines without further
    // reads when its tables provably extend past it; a sparse file
    // with small tables falls through to the prefix parse below.
    // Fail-closed under races — the held prefix re-checks before
    // parsing, and a shrunk file re-proves under its new pin.
    if len > retention && raw_scan_tables_past_retention(file, retention) {
        return Err(decline());
    }
    // Fast path: prove from the fetched tables when the fetch holds
    // them whole and the bracketed proof is authoritative. Any fetch
    // failure, truncation, mirror doubt, or unproven answer declines
    // into the contiguous read below, so verdicts agree with the
    // whole-file path by construction while only the parsed tables
    // move. With no names wanted the call asks for metadata only:
    // the ranged fetch answers without running or charging the
    // exports proof at all, exactly like the bytes arm below. One
    // per-open hash account covers the ranged attempt and any
    // fallback it declines into — a declined proof's spend is never
    // refunded into a second full allowance.
    if wanted.is_empty() {
        if let Ok(ranged) =
            crate::ranged::fetch_ranged_elf(file, |file, bytes, offset| reader(file, bytes, offset))
            && crate::ranged::ranged_complete_for_raw_scan(&ranged)
        {
            let proof = crate::ranged::RangedProof {
                ranged,
                walk: crate::elf::ExportWalk::default(),
                agree: true,
                resolved: true,
                hash_bytes: 0,
                hash_steps: 0,
                hash_exhausted: false,
            };
            return raw_scan_facts_from_ranged(&proof, wanted);
        }
    } else if let Ok(proof) = crate::ranged::fetch_ranged_elf_with_proof_budget(
        file,
        |file, bytes, offset| reader(file, bytes, offset),
        wanted,
        hash_budget,
    ) {
        let authoritative = crate::ranged::ranged_exports_authoritative(
            &proof.ranged,
            proof.agree,
            proof.walk.witness_fault,
            proof.walk.uncovered,
        ) && proof.resolved;
        if crate::ranged::ranged_complete_for_raw_scan(&proof.ranged) && authoritative {
            return raw_scan_facts_from_ranged(&proof, wanted);
        }
    }
    match crate::identity::read_object_bytes_capped(
        file,
        |file, bytes, offset| reader(file, bytes, offset),
        retention,
    )? {
        crate::identity::CappedRead::Complete { data, .. } => {
            raw_scan_facts_from_bytes_with_names_budget(&data, wanted, None, hash_budget)
        }
        crate::identity::CappedRead::OverCap { prefix } => {
            // Tables past the retention decline — unless every table
            // the facts read already sits inside the retained prefix
            // (a sparse file with small tables): then the trailing
            // bytes are provably irrelevant and the prefix parses
            // complete, with GOT name windows read positioned.
            if !raw_scan_spans_within_prefix(&prefix) {
                return Err(decline());
            }
            let mut names_at = |offset: u64, len: usize| -> Option<Vec<u8>> {
                let mut bytes = vec![0u8; len];
                let (done, error) =
                    loop_read_capped_at(&mut bytes, offset, |slot, at| file.read_at(slot, at));
                if error.is_some() {
                    return None;
                }
                bytes.truncate(done);
                Some(bytes)
            };
            raw_scan_facts_from_bytes_with_names_budget(
                &prefix,
                wanted,
                Some(&mut names_at),
                hash_budget,
            )
        }
    }
}
