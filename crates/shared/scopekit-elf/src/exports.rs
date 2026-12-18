//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The shared exports walk, the function-start proof, the raw-scan
//! metadata inventory, and the dynamic-section readers. Every walk goes
//! through the classified and segment-validated parse, so corrupt
//! headers refuse before any address translation.

use object::read::elf::FileHeader as _;
use object::read::elf::ProgramHeader as _;
use object::read::elf::SectionHeader as _;
use object::{Object as _, ObjectSection as _, ObjectSymbol as _, SymbolKind};

use crate::ElfError;
use crate::classify::{ElfAbi, classified_validated_object, executable_file_offset, file_offset};

/// File-derived facts for raw memory scanning. Structural metadata may
/// contain function addresses, but those words are not ordinal anchors.
#[derive(Debug)]
pub struct RawScanElfFacts {
    pub abi: ElfAbi,
    pub exports: Vec<(String, u64)>,
    /// A caller-chosen presence name appears among the image's dynamic
    /// symbols in any symbol type — including non-definitions
    /// (`STT_GNU_IFUNC`, absolute) that `is_definition` excludes from
    /// `exports`. The crate names no callee vocabulary: callers pass
    /// their own names (the observer passes its interface getters).
    pub presence_present: bool,
    /// Sticky: the exports walk skipped a symbol it could not read
    /// (unreadable name) or translate (a wanted definition outside every
    /// segment), so `exports` may be incomplete.
    pub witness_fault: bool,
    pub excluded_anchor_ranges: Vec<(u64, u64)>,
    pub structural_bytes: u64,
    pub work_units: u64,
}

/// The shared exports walk: names from `wanted` that the image exports in
/// `.dynsym`, in dynsym order with their file offsets, plus the two
/// witness-completeness bits the prefix proof relies on (see
/// [`RawScanElfFacts`]). Per-symbol faults skip the symbol; the walk
/// itself cannot fail.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExportWalk {
    pub exports: Vec<(String, u64)>,
    pub presence_present: bool,
    pub witness_fault: bool,
}

pub(crate) fn exports_matching_in_object(
    object: &object::File<'_>,
    wanted: &[&str],
    presence: &[&str],
) -> ExportWalk {
    let mut found = Vec::new();
    let mut presence_present = false;
    let mut witness_fault = false;
    for symbol in object.dynamic_symbols() {
        let Ok(name) = symbol.name() else {
            // An unreadable name: the walk cannot tell whether this
            // symbol was wanted, so the witness may be incomplete.
            witness_fault = true;
            continue;
        };
        // Presence is recorded whatever the symbol type — including
        // non-definitions (`STT_GNU_IFUNC`, absolute) the
        // `is_definition` filter below excludes from `found` — and
        // whatever the caller asked for, so a narrow `wanted` cannot
        // hide a routed name from the prefix proof.
        if presence.contains(&name) {
            presence_present = true;
        }
        if !wanted.contains(&name) || !symbol.is_definition() {
            continue;
        }
        if let Some(offset) = file_offset(object, symbol.address()) {
            found.push((name.to_string(), offset));
        } else {
            // A wanted definition outside every segment: dropped from
            // the witness, so the witness may be incomplete.
            witness_fault = true;
        }
    }
    ExportWalk {
        exports: found,
        presence_present,
        witness_fault,
    }
}

/// File offsets of proven function entries: every `STT_FUNC` definition in
/// `.dynsym`/`.symtab` plus every `.eh_frame_hdr` FDE start, mapped through
/// the executable load segments only. A symbol or FDE start in a data
/// segment contributes nothing — a uprobe is never proven at a data
/// offset. Sorted, deduplicated. Best-effort over already-parsed
/// bytes: a corrupt unwind table contributes nothing (its symbols still
/// count), and an absent `.eh_frame_hdr` is simply no FDE proof — the
/// caller fails closed when the set is empty. No I/O.
pub(crate) fn function_starts_in_object(object: &object::File<'_>) -> Vec<u64> {
    let mut starts = Vec::new();
    for symbol in object.dynamic_symbols().chain(object.symbols()) {
        if !symbol.is_definition() || symbol.kind() != SymbolKind::Text {
            continue;
        }
        if let Some(offset) = executable_file_offset(object, symbol.address()) {
            starts.push(offset);
        }
    }
    if let Some(section) = object.section_by_name(".eh_frame_hdr")
        && let Ok(data) = section.data()
    {
        starts.extend(eh_frame_hdr_starts(object, section.address(), data));
    }
    starts.sort_unstable();
    starts.dedup();
    starts
}

/// FDE initial locations from `.eh_frame_hdr`'s binary-search table, as file
/// offsets. Parses only the header's table (never the full `.eh_frame`):
/// version, three pointer encodings, the frame pointer, the FDE count, then
/// that many `(initial_location, fde_address)` pairs. Every read is
/// bounds-checked; any corrupt/truncated/unsupported encoding yields the
/// locations parsed so far (possibly none) instead of an error, so callers
/// treat a missing proof as unproven rather than a parse failure.
fn eh_frame_hdr_starts(object: &object::File<'_>, section_address: u64, data: &[u8]) -> Vec<u64> {
    let mut starts = Vec::new();
    if data.len() < 4 || data[0] != 1 {
        return starts;
    }
    let eh_frame_ptr_enc = data[1];
    let fde_count_enc = data[2];
    let table_enc = data[3];
    if table_enc == 0xff {
        return starts;
    }
    // Indirect table entries point through runtime addresses the observer
    // must not dereference; a table that needs them contributes no proof.
    if table_enc & 0x80 != 0 {
        return starts;
    }
    let address_size = match object.architecture() {
        object::Architecture::X86_64 => 8,
        object::Architecture::I386 => 4,
        _ => return starts,
    };
    let mut pos = 4usize;
    // The frame pointer itself is not a function start; skip it.
    let Some(next) = eh_pe_skip(data, pos, eh_frame_ptr_enc, address_size) else {
        return starts;
    };
    pos = next;
    let Some((fde_count, next)) =
        eh_pe_read(data, pos, section_address, fde_count_enc, address_size)
    else {
        return starts;
    };
    pos = next;
    let Ok(fde_count) = usize::try_from(fde_count) else {
        return starts;
    };
    for _ in 0..fde_count {
        let Some((location, next)) =
            eh_pe_read(data, pos, section_address, table_enc, address_size)
        else {
            break;
        };
        pos = next;
        let Some(next) = eh_pe_skip(data, pos, table_enc, address_size) else {
            break;
        };
        pos = next;
        if let Some(offset) = executable_file_offset(object, location) {
            starts.push(offset);
        }
    }
    starts
}

/// Size of one `DW_EH_PE_*` value, or `None` when the encoding is omitted,
/// indirect, unknown, or runs past `data`.
fn eh_pe_skip(data: &[u8], pos: usize, encoding: u8, address_size: usize) -> Option<usize> {
    if encoding == 0xff || encoding & 0x80 != 0 {
        return None;
    }
    match encoding & 0x0f {
        0x00 => data
            .len()
            .checked_sub(pos)
            .and_then(|left| (left >= address_size).then(|| pos + address_size)),
        0x02 | 0x0a => (data.len() >= pos + 2).then(|| pos + 2),
        0x03 | 0x0b => (data.len() >= pos + 4).then(|| pos + 4),
        0x04 | 0x0c => (data.len() >= pos + 8).then(|| pos + 8),
        0x01 | 0x09 => {
            let mut end = pos;
            loop {
                let byte = *data.get(end)?;
                end += 1;
                if byte & 0x80 == 0 {
                    break;
                }
                // A LEB128 longer than 10 bytes cannot be a 64-bit value.
                if end - pos > 10 {
                    return None;
                }
            }
            Some(end)
        }
        _ => None,
    }
}

/// One `DW_EH_PE_*` value plus the offset past it. `pcrel` is relative to
/// the value's own address (`section_address + pos`); `datarel` in an
/// `.eh_frame_hdr` table is relative to the header's own address.
fn eh_pe_read(
    data: &[u8],
    pos: usize,
    section_address: u64,
    encoding: u8,
    address_size: usize,
) -> Option<(u64, usize)> {
    if encoding == 0xff || encoding & 0x80 != 0 {
        return None;
    }
    let raw: i64 = match encoding & 0x0f {
        0x00 => {
            if address_size == 8 {
                i64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?)
            } else {
                i64::from(u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?))
            }
        }
        0x02 => i64::from(u16::from_le_bytes(data.get(pos..pos + 2)?.try_into().ok()?)),
        0x03 => i64::from(u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?)),
        0x04 => u64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?) as i64,
        0x0a => i64::from(i16::from_le_bytes(data.get(pos..pos + 2)?.try_into().ok()?)),
        0x0b => i64::from(i32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?)),
        0x0c => i64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?),
        0x01 => {
            let mut value: u64 = 0;
            let mut shift = 0;
            let mut end = pos;
            loop {
                let byte = *data.get(end)?;
                end += 1;
                if shift < 64 {
                    value |= u64::from(byte & 0x7f) << shift;
                }
                if byte & 0x80 == 0 {
                    break;
                }
                shift += 7;
                if end - pos > 10 {
                    return None;
                }
            }
            value as i64
        }
        0x09 => {
            let mut value: i64 = 0;
            let mut shift = 0;
            let mut end = pos;
            let byte = loop {
                let byte = *data.get(end)?;
                end += 1;
                if shift < 64 {
                    value |= i64::from(byte & 0x7f) << shift;
                }
                shift += 7;
                if byte & 0x80 == 0 {
                    break byte;
                }
                if end - pos > 10 {
                    return None;
                }
            };
            if shift < 64 && byte & 0x40 != 0 {
                value |= !0 << shift;
            }
            value
        }
        _ => return None,
    };
    let next = eh_pe_skip(data, pos, encoding, address_size)?;
    let base: i64 = match encoding & 0x70 {
        0x00 => 0,
        0x10 => (section_address as i64).wrapping_add(pos as i64),
        0x30 => section_address as i64,
        _ => return None,
    };
    Some((base.wrapping_add(raw) as u64, next))
}

// Sorted disjoint intervals keep section/segment clipping linear after one
// indexed collection; untrusted ELF tables never cause an S x P walk.
fn merge_raw_metadata_ranges(ranges: &mut Vec<(u64, u64)>, work: &mut u64) {
    let count = ranges.len() as u64;
    *work = work.saturating_add(count.saturating_mul(u64::from(count.max(1).ilog2()) + 2));
    ranges.sort_unstable();
    let mut kept = 0usize;
    for index in 0..ranges.len() {
        let (start, end) = ranges[index];
        if kept > 0 && start <= ranges[kept - 1].1 {
            ranges[kept - 1].1 = ranges[kept - 1].1.max(end);
        } else {
            ranges[kept] = (start, end);
            kept += 1;
        }
    }
    ranges.truncate(kept);
}

fn intersect_raw_metadata_ranges(
    left: &[(u64, u64)],
    right: &[(u64, u64)],
    out: &mut Vec<(u64, u64)>,
    work: &mut u64,
) {
    let (mut a, mut b) = (0, 0);
    while a < left.len() && b < right.len() {
        *work = work.saturating_add(1);
        let start = left[a].0.max(right[b].0);
        let end = left[a].1.min(right[b].1);
        if start < end {
            out.push((start, end));
        }
        if left[a].1 <= right[b].1 {
            a += 1;
        } else {
            b += 1;
        }
    }
}

fn subtract_raw_zero_fill_projections(
    ranges: Vec<(u64, u64)>,
    zero_fill: &[(u64, u64)],
    work: &mut u64,
) -> Vec<(u64, u64)> {
    let mut retained = Vec::new();
    let mut at = 0;
    for (mut start, end) in ranges {
        *work = work.saturating_add(1);
        while at < zero_fill.len() && zero_fill[at].1 <= start {
            *work = work.saturating_add(1);
            at += 1;
        }
        while at < zero_fill.len() && zero_fill[at].0 < end {
            *work = work.saturating_add(1);
            if start < zero_fill[at].0 {
                retained.push((start, zero_fill[at].0));
            }
            start = start.max(zero_fill[at].1);
            if start >= end {
                break;
            }
            at += 1;
        }
        if start < end {
            retained.push((start, end));
        }
    }
    retained
}

pub(crate) fn raw_scan_facts_from_bytes(
    data: &[u8],
    wanted: &[&str],
    presence: &[&str],
) -> Result<RawScanElfFacts, ElfError> {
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
                if segment.p_type(endian) != object::elf::PT_LOAD {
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
            // Only exact GOT names need strings, and each check examines
            // at most nine bytes rather than searching an unbounded name —
            // so the charge below counts examined bytes, never the whole
            // name table (a 2 GiB sparse `.shstrtab` costs bytes, and a
            // later real object still scans in the same pass).
            let names = elf
                .elf_header()
                .section_strings_index(endian, elf.data())
                .ok()
                .and_then(|index| sections.section(index).ok())
                .and_then(|section| section.data(endian, elf.data()).ok())
                .unwrap_or(&[]);
            let mut got_checks = 0u64;
            for section in sections.iter() {
                let flags: u64 = section.sh_flags(endian).into();
                if flags & u64::from(object::elf::SHF_ALLOC) == 0 {
                    continue;
                }
                let kind = section.sh_type(endian);
                if kind == object::elf::SHT_PROGBITS {
                    got_checks = got_checks.saturating_add(1);
                }
                let got = kind == object::elf::SHT_PROGBITS
                    && names
                        .get(section.sh_name(endian) as usize..)
                        .is_some_and(|name| {
                            name.starts_with(b".got\0") || name.starts_with(b".got.plt\0")
                        });
                let metadata = matches!(
                    kind,
                    object::elf::SHT_SYMTAB
                        | object::elf::SHT_STRTAB
                        | object::elf::SHT_RELA
                        | object::elf::SHT_HASH
                        | object::elf::SHT_DYNAMIC
                        | object::elf::SHT_NOTE
                        | object::elf::SHT_REL
                        | object::elf::SHT_DYNSYM
                        | object::elf::SHT_INIT_ARRAY
                        | object::elf::SHT_FINI_ARRAY
                        | object::elf::SHT_PREINIT_ARRAY
                        | object::elf::SHT_GROUP
                        | object::elf::SHT_SYMTAB_SHNDX
                        | object::elf::SHT_RELR
                        | object::elf::SHT_GNU_HASH
                        | object::elf::SHT_GNU_VERDEF
                        | object::elf::SHT_GNU_VERNEED
                        | object::elf::SHT_GNU_VERSYM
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
            got_checks.saturating_mul(9).min(names.len() as u64)
        }};
    }
    let examined_names_bytes = match &object {
        object::File::Elf32(elf) => collect!(elf),
        object::File::Elf64(elf) => collect!(elf),
        _ => unreachable!("classified ELF"),
    };
    let walk = exports_matching_in_object(&object, wanted, presence);
    Ok(RawScanElfFacts {
        abi,
        exports: walk.exports,
        presence_present: walk.presence_present,
        witness_fault: walk.witness_fault,
        excluded_anchor_ranges: ranges,
        // export_table_bytes already includes the ELF/program headers.
        structural_bytes: export_table_bytes(&object, data.len() as u64)
            .saturating_add(examined_names_bytes)
            .min(data.len() as u64),
        work_units,
    })
}

/// Structural bytes the export query logically consumed: the ELF header, the
/// program- and section-header tables, and the dynamic-symbol, dynamic-string
/// and dynamic tables as present. Computed from the parsed tables — an honest
/// lower bound any correct implementation must move — clamped to the mapped
/// length so a corrupt section header claiming a larger-than-file table
/// cannot inflate the charge beyond the logical mapped range. Lying spans
/// (out-of-bounds data) charge nothing: the lazy walk skips them (I-1).
pub(crate) fn export_table_bytes(object: &object::File<'_>, mmap_len: u64) -> u64 {
    macro_rules! tables {
        ($elf:expr) => {{
            let elf = $elf;
            let endian = elf.endian();
            let mut bytes = std::mem::size_of_val(elf.elf_header()) as u64;
            bytes = bytes.saturating_add(std::mem::size_of_val(elf.elf_program_headers()) as u64);
            let sections = elf.elf_section_table();
            let shdr = sections
                .iter()
                .next()
                .map(|header| {
                    (sections.len() as u64).saturating_mul(std::mem::size_of_val(header) as u64)
                })
                .unwrap_or(0);
            bytes = bytes.saturating_add(shdr);
            let dynsym = elf.elf_dynamic_symbol_table();
            bytes = bytes.saturating_add(std::mem::size_of_val(dynsym.symbols()) as u64);
            let strings = dynsym.string_section();
            if strings.0 != 0 {
                if let Ok(header) = sections.section(strings) {
                    // Lying dynstr (data past EOF) charges nothing: the walk
                    // skips its names (I-1), so the charge must not trust the
                    // raw `sh_size`.
                    if header.data(endian, elf.data()).is_ok() {
                        let size: u64 = header.sh_size(endian).into();
                        bytes = bytes.saturating_add(size);
                    }
                }
            }
            if let Ok(dynamic) = elf.elf_dynamic_table() {
                bytes = bytes.saturating_add(std::mem::size_of_val(dynamic.dynamics()) as u64);
            }
            bytes
        }};
    }
    match object {
        object::File::Elf32(object) => tables!(object).min(mmap_len),
        object::File::Elf64(object) => tables!(object).min(mmap_len),
        // Only reachable without the `classified_object` gate, which the one
        // caller applies; no ELF tables exist to charge.
        _ => 0,
    }
}

pub(crate) fn needed_libraries_in_object(
    object: &object::File<'_>,
) -> Result<Vec<String>, ElfError> {
    macro_rules! walk {
        ($elf:expr) => {{
            // Absent dynamic section means statically linked: no names.
            // Corrupt table data refuses instead of yielding a partial list.
            let table = $elf
                .elf_dynamic_table()
                .map_err(|_| ElfError::InvalidDynamicTable)?;
            let mut needed = Vec::new();
            for entry in table.iter() {
                if entry.tag != object::elf::DT_NEEDED {
                    continue;
                }
                let bytes = table
                    .string(entry)
                    .map_err(|_| ElfError::InvalidNeededString)?;
                let name = std::str::from_utf8(bytes).map_err(|_| ElfError::NeededNotUtf8)?;
                needed.push(name.to_string());
            }
            return Ok(needed);
        }};
    }
    match object {
        object::File::Elf32(object) => walk!(object),
        object::File::Elf64(object) => walk!(object),
        _ => unreachable!("classified ELF"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_keeps_disjoint_sorted_intervals() {
        let mut ranges = vec![(10, 20), (0, 5), (15, 25), (30, 30), (5, 10)];
        let mut work = 0;
        merge_raw_metadata_ranges(&mut ranges, &mut work);
        // Touching ranges merge: [0,5] + [5,10] + [10,20] + [15,25].
        assert_eq!(ranges, vec![(0, 25), (30, 30)]);
        assert!(work > 0);
        let mut empty = Vec::new();
        merge_raw_metadata_ranges(&mut empty, &mut work);
        assert!(empty.is_empty());
    }

    #[test]
    fn intersect_clips_linearly() {
        let mut out = Vec::new();
        let mut work = 0;
        intersect_raw_metadata_ranges(&[(0, 10), (20, 30)], &[(5, 25)], &mut out, &mut work);
        assert_eq!(out, vec![(5, 10), (20, 25)]);
        assert!(work > 0);
    }

    #[test]
    fn subtract_removes_zero_fill_projections() {
        let mut work = 0;
        // Abutting the fill start keeps the byte: the fill covers
        // [10, 20), so [0, 10) survives whole.
        assert_eq!(
            subtract_raw_zero_fill_projections(vec![(0, 10)], &[(10, 20)], &mut work),
            vec![(0, 10)]
        );
        assert_eq!(
            subtract_raw_zero_fill_projections(vec![(0, 30)], &[(10, 20)], &mut work),
            vec![(0, 10), (20, 30)]
        );
        assert_eq!(
            subtract_raw_zero_fill_projections(vec![(12, 18)], &[(10, 20)], &mut work),
            Vec::<(u64, u64)>::new()
        );
    }

    #[test]
    fn eh_pointer_encodings_read_and_skip() {
        // Absolute 8/4/2/1-byte forms plus signed twins.
        let data = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // 0: abs64
            0x01, 0x02, 0x03, 0x04, // 8: abs32/uleb? no: fixed
        ];
        assert_eq!(eh_pe_skip(&data, 0, 0x00, 8), Some(8));
        assert_eq!(
            eh_pe_read(&data, 0, 0x4000, 0x00, 8).unwrap().0,
            0x8877_6655_4433_2211
        );
        assert_eq!(eh_pe_skip(&data, 8, 0x03, 8), Some(12));
        assert_eq!(
            eh_pe_read(&data, 8, 0x4000, 0x03, 8).unwrap().0,
            0x0403_0201
        );
        // Signed forms sign-extend.
        assert_eq!(
            eh_pe_read(&[0xff, 0xff], 0, 0, 0x0a, 8).unwrap().0,
            u64::MAX
        );
        assert_eq!(
            eh_pe_read(&[0xff, 0xff, 0xff, 0xff], 0, 0, 0x0b, 8)
                .unwrap()
                .0,
            u64::MAX
        );
        // Omitted, indirect and unknown encodings refuse.
        assert_eq!(eh_pe_skip(&data, 0, 0xff, 8), None);
        assert_eq!(eh_pe_skip(&data, 0, 0x80, 8), None);
        assert_eq!(eh_pe_skip(&data, 0, 0x05, 8), None);
        assert_eq!(eh_pe_read(&data, 0, 0, 0xff, 8), None);
        // Short data refuses.
        assert_eq!(eh_pe_skip(&data, 11, 0x03, 8), None);
        assert_eq!(eh_pe_read(&data, 11, 0, 0x03, 8), None);
    }

    #[test]
    fn eh_leb128_caps_at_ten_bytes_with_sign_extension() {
        // uleb128 0x3fff: [0xff, 0x7f].
        assert_eq!(eh_pe_read(&[0xff, 0x7f], 0, 0, 0x01, 8).unwrap().0, 0x3fff);
        // sleb128 -1: [0x7f].
        assert_eq!(eh_pe_read(&[0x7f], 0, 0, 0x09, 8).unwrap().0, u64::MAX);
        // sleb128 -128: [0x80, 0x7f].
        assert_eq!(
            eh_pe_read(&[0x80, 0x7f], 0, 0, 0x09, 8).unwrap().0,
            u64::MAX - 127
        );
        // Eleven continuation bytes cannot be a 64-bit value.
        let long = [0x80; 11];
        assert_eq!(eh_pe_skip(&long, 0, 0x01, 8), None);
        assert_eq!(eh_pe_read(&long, 0, 0, 0x01, 8), None);
        // Ten continuation bytes plus a terminator still parse (the
        // cap refuses the eleventh continuation, not the tenth).
        let mut eleven = [0x80; 11];
        eleven[10] = 0x01;
        assert_eq!(eh_pe_skip(&eleven, 0, 0x01, 8), Some(11));
        assert!(eh_pe_read(&eleven, 0, 0, 0x01, 8).is_some());
    }

    #[test]
    fn eh_bases_cover_absolute_pcrel_and_datarel() {
        let data = [0u8, 0, 0, 0, 0x10, 0x00];
        // pcrel: section address + position + raw.
        assert_eq!(
            eh_pe_read(&data, 4, 0x4000, 0x12, 8).unwrap(),
            (0x4000 + 4 + 0x10, 6)
        );
        // datarel: section address + raw.
        assert_eq!(
            eh_pe_read(&data, 4, 0x4000, 0x32, 8).unwrap(),
            (0x4000 + 0x10, 6)
        );
        // absolute: raw only.
        assert_eq!(eh_pe_read(&data, 4, 0x4000, 0x02, 8).unwrap(), (0x10, 6));
        // Unknown application bits refuse.
        assert_eq!(eh_pe_read(&data, 4, 0x4000, 0x22, 8), None);
        assert_eq!(eh_pe_read(&data, 4, 0x4000, 0x42, 8), None);
    }
}
