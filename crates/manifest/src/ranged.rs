//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scattered (ranged) ELF proofs: the same verdicts as the contiguous
//! prefix proof, from positioned reads at the tables' offsets instead
//! of a leading prefix. The bound is on memory, never on file offset:
//! every fetched range is length-capped, so tables past the retention
//! prove instead of refusing — while crafted spans truncate into
//! doubt, never into retention.
//!
//! The walks mirror `object`'s section-driven semantics exactly
//! (first table of each kind, table order, `is_definition`, NUL-and-
//! UTF-8 names, first containing segment in program order); the
//! agreement tests prove the mirror against the contiguous path.

// The scattered exports dispatch wires the fetch, the export walk
// and the agreement up; the defined-side walkers and the snapshot
// fields stay unit-tested until the defined-side dispatch lands.
#![allow(dead_code)]

use crate::elf::{
    ElfAbi, ElfHeaderLayout, MAX_EXPORT_MATCHES, MAX_INTERPRETER_BYTES, SymbolFact,
    SymbolViewSpans, dynamic_symbol_views_agree, elf_header_layout, section_table_range,
    section0_location, table_bounds_from_header,
};
use object::elf;
use std::os::unix::fs::MetadataExt as _;

/// Bound on one fetched symbol/string span (dynamic symbols, dynamic
/// strings, static symbols, static strings): 64 MiB. Real spans fit
/// with headroom (pandoc's 43.7 MB `.dynstr` is the largest known);
/// a span past it truncates into a faulted walk (found positives
/// stay sound, misses doubt) instead of retention.
pub(crate) const RANGED_SYMBOL_SPAN_BYTES: u64 = 64 * 1024 * 1024;

/// Bound on the fetched dynamic array: 1 MiB (65536 sixteen-byte
/// entries, matching [`MAX_DYNAMIC_ENTRIES_SCANNED`]). A table past
/// it truncates; without its `DT_NULL` the agreement doubts.
pub(crate) const RANGED_DYNAMIC_BYTES: u64 = 1024 * 1024;

/// One parsed section header: original file offsets, never remapped.
/// Only the walk fields are kept (type, location, link, stride).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RangedSection {
    pub section_type: u32,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub entry_size: u64,
}

/// One parsed program header load: original addresses and file
/// ranges, in program order (translation takes the first containing
/// segment, exactly like the contiguous path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RangedLoad {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

/// Fetch completeness of one symbol/string table: absent tables walk
/// empty (sound — nothing to see), truncated ones walk what's there
/// and fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RangedTable {
    Absent,
    Complete,
    Truncated,
}

/// The fetched ranges plus their walks: every offset stays in the
/// original file domain; nothing is remapped or stitched.
#[derive(Debug)]
pub(crate) struct RangedElf {
    pub class64: bool,
    pub abi: ElfAbi,
    pub loads: Vec<RangedLoad>,
    pub sections: Vec<RangedSection>,
    pub dynamic_bytes: Vec<u8>,
    /// A `PT_DYNAMIC` segment is present (even an empty one): the
    /// exports-authority mirror keys on presence, exactly like the
    /// contiguous proof, not on fetched bytes.
    pub has_dynamic_segment: bool,
    pub dynsym: Vec<u8>,
    pub dynsym_span: (u64, u64),
    pub dynsym_table: RangedTable,
    pub dynstr: Vec<u8>,
    pub dynstr_span: (u64, u64),
    pub dynstr_table: RangedTable,
    pub symtab: Vec<u8>,
    pub symtab_table: RangedTable,
    pub symtab_strtab: Vec<u8>,
    pub symtab_strtab_table: RangedTable,
    pub interp: Vec<u8>,
    pub executable_ranges: Vec<(u64, u64)>,
}

fn word_at(bytes: &[u8], at: usize, w_size: usize) -> Option<u64> {
    let slice = bytes.get(at..at + w_size)?;
    let mut padded = [0u8; 8];
    padded[..w_size].copy_from_slice(slice);
    Some(u64::from_le_bytes(padded))
}

fn half_at(bytes: &[u8], at: usize) -> Option<u64> {
    bytes
        .get(at..at + 2)
        .map(|slice| u16::from_le_bytes([slice[0], slice[1]]) as u64)
}

/// One positioned read looped to full, EOF, or a fatal error, like
/// the header probe: short reads continue, interrupts retry, EOF
/// ends. Returns the bytes actually moved.
fn loop_pread(
    reader: &mut impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
    mut buf: &mut [u8],
    mut offset: u64,
) -> Result<usize, String> {
    let mut done = 0usize;
    while !buf.is_empty() {
        match reader(buf, offset) {
            Ok(0) => break,
            Ok(read) => {
                done += read;
                let (_, rest) = buf.split_at_mut(read.min(buf.len()));
                buf = rest;
                offset = offset.saturating_add(read as u64);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(format!("read failed: {error}")),
        }
    }
    Ok(done)
}

/// Fetch one capped range: at most `cap` bytes from `offset`, with
/// the completeness of the `want`-byte span. Short of the cap means
/// EOF (corrupt when the pin below agrees the file did not move).
fn fetch_range(
    reader: &mut impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
    offset: u64,
    want: u64,
    cap: u64,
) -> Result<(Vec<u8>, bool), String> {
    let take = want.min(cap);
    let take_len = usize::try_from(take).map_err(|_| "range length does not fit usize")?;
    let mut bytes = vec![0u8; take_len];
    let moved = loop_pread(reader, &mut bytes, offset)?;
    bytes.truncate(moved);
    Ok((bytes, want <= cap && moved as u64 >= want))
}

fn parse_section(entry: &[u8], class64: bool) -> Option<RangedSection> {
    if class64 {
        if entry.len() < 64 {
            return None;
        }
        let word = |at: usize| u64::from_le_bytes(entry[at..at + 8].try_into().unwrap());
        let half = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap());
        Some(RangedSection {
            section_type: half(4),
            offset: word(24),
            size: word(32),
            link: half(40),
            entry_size: word(56),
        })
    } else {
        if entry.len() < 40 {
            return None;
        }
        let word = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap()) as u64;
        let half = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap());
        Some(RangedSection {
            section_type: half(4),
            offset: word(16),
            size: word(20),
            link: half(24),
            entry_size: word(36),
        })
    }
}

fn parse_load(entry: &[u8], class64: bool, w_size: usize) -> Option<RangedLoad> {
    let (o_offset, o_vaddr, o_filesz, o_memsz, o_flags) = if class64 {
        (8, 16, 32, 40, 4)
    } else {
        (4, 8, 16, 20, 24)
    };
    if entry.len() < o_flags + 4 {
        return None;
    }
    let flags = u32::from_le_bytes(entry[o_flags..o_flags + 4].try_into().unwrap());
    Some(RangedLoad {
        vaddr: word_at(entry, o_vaddr, w_size)?,
        offset: word_at(entry, o_offset, w_size)?,
        filesz: word_at(entry, o_filesz, w_size)?,
        memsz: word_at(entry, o_memsz, w_size)?,
        flags,
    })
}

/// One fetched span: its bytes, its original `(offset, length)`
/// claim, and whether the bytes are the whole span.
type FetchedSpan = (Vec<u8>, (u64, u64), RangedTable);

/// Fetch one symbol/string span: absent stays absent, otherwise at
/// most the span cap. Completeness distinguishes over-cap spans
/// (truncated into doubt) from short reads (corruption when the pin
/// below agrees the file did not move — checked by the caller).
fn fetch_span(
    reader: &mut impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
    span: Option<(u64, u64)>,
) -> Result<FetchedSpan, String> {
    let Some((off, len)) = span else {
        return Ok((Vec::new(), (0, 0), RangedTable::Absent));
    };
    let (bytes, complete) = fetch_range(reader, off, len, RANGED_SYMBOL_SPAN_BYTES)?;
    let table = if complete {
        RangedTable::Complete
    } else {
        RangedTable::Truncated
    };
    Ok((bytes, (off, len), table))
}

/// Fetch the ranged proof: the header, program headers, section
/// table, dynamic array, symbol/string spans and interpreter, each
/// at its offset and each length-capped. A size/timestamp pin
/// brackets the fetch: anything that moved under it refuses as torn
/// instead of mixing generations. Short of a span with a matching
/// pin is corruption (bytes claimed past EOF), exactly as the
/// contiguous parse refuses out-of-range tables.
pub(crate) fn fetch_ranged_elf(
    file: &std::fs::File,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<RangedElf, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let pin = (
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    );
    let mut read_at = |bytes: &mut [u8], offset: u64| reader(file, bytes, offset);
    let check_pin = |file: &std::fs::File| -> Result<u64, String> {
        let after = file
            .metadata()
            .map_err(|error| format!("metadata failed: {error}"))?;
        if (
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) != pin
        {
            return Err("file changed during read; scattered proof unproven".into());
        }
        Ok(after.len())
    };

    let (ehdr, _) = fetch_range(&mut read_at, 0, 64, 64)?;
    if ehdr.len() < 64 || ehdr[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Err("not an ELF object".into());
    }
    let class = ehdr[4];
    let layout @ ElfHeaderLayout { w_size, .. } =
        elf_header_layout(class).ok_or_else(|| "not a 32- or 64-bit ELF object".to_string())?;
    let class64 = class == 2;
    if ehdr[5] != 1 {
        return Err("not a little-endian ELF object".into());
    }
    if ehdr[6] != 1 {
        return Err("not a current-version ELF object".into());
    }
    let machine = u16::from_le_bytes(ehdr[18..20].try_into().unwrap());
    let abi = match (class64, machine) {
        (true, 62) => ElfAbi::Lp64,
        (false, 3) => ElfAbi::Ilp32,
        _ => {
            return Err(format!(
                "not a conventional x86 Linux ELF object (class {}, machine {machine})",
                if class64 { 64 } else { 32 }
            ));
        }
    };
    let section0 = match section0_location(&ehdr) {
        None => None,
        Some((offset, size)) => {
            let (bytes, complete) = fetch_range(&mut read_at, offset, size as u64, size as u64)?;
            if !complete {
                return Err("section 0 extends past end of file".into());
            }
            Some(bytes)
        }
    };
    let bounds = table_bounds_from_header(&ehdr, section0.as_deref())?;
    let phoff = word_at(&ehdr, layout.o_phoff, w_size).unwrap_or(0);
    let phentsize = half_at(&ehdr, layout.o_phentsize).unwrap_or(0);
    let phnum = bounds.program_entries;
    let phdr_size = if class64 { 56u64 } else { 32u64 };
    if phentsize != 0 && phentsize != phdr_size {
        return Err("program entry size mismatch".into());
    }
    let (phdrs, phdrs_complete) = fetch_range(
        &mut read_at,
        phoff,
        phnum.saturating_mul(phdr_size),
        phnum.saturating_mul(phdr_size),
    )?;
    if !phdrs_complete {
        return Err("program table extends past end of file".into());
    }
    let file_len = check_pin(file)?;
    let mut loads = Vec::new();
    let mut dynamic_range = None;
    let mut interp_ranges = Vec::new();
    for index in 0..phnum {
        let at = (index as usize).saturating_mul(phdr_size as usize);
        let Some(entry) = phdrs.get(at..at + phdr_size as usize) else {
            return Err("program table extends past end of file".into());
        };
        let tag = u32::from_le_bytes(entry[0..4].try_into().unwrap());
        if tag == elf::PT_LOAD {
            let Some(load) = parse_load(entry, class64, w_size) else {
                return Err("program entry extends past end of file".into());
            };
            loads.push(load);
        } else if tag == elf::PT_DYNAMIC && dynamic_range.is_none() {
            let Some(load) = parse_load(entry, class64, w_size) else {
                return Err("program entry extends past end of file".into());
            };
            dynamic_range = Some((load.offset, load.filesz));
        } else if tag == elf::PT_INTERP {
            let Some(load) = parse_load(entry, class64, w_size) else {
                return Err("program entry extends past end of file".into());
            };
            interp_ranges.push((load.offset, load.filesz));
        }
    }
    if interp_ranges.len() > 1 {
        return Err("ELF contains more than one PT_INTERP segment".into());
    }
    let interp_range = interp_ranges.first().copied();
    let mut executable_ranges = Vec::new();
    for load in &loads {
        load.vaddr
            .checked_add(load.memsz)
            .ok_or_else(|| "segment virtual-address range overflows u64".to_string())?;
        let end = load
            .offset
            .checked_add(load.filesz)
            .ok_or_else(|| "segment file range overflows u64".to_string())?;
        if end > file_len {
            return Err("segment file range extends past end of file".into());
        }
        if load.flags & elf::PF_X != 0 {
            executable_ranges.push((load.offset, end));
        }
    }

    let mut sections = Vec::new();
    if let Some((shoff, table_len)) = section_table_range(&ehdr, &bounds) {
        let (table, table_complete) =
            fetch_range(&mut read_at, shoff, table_len as u64, table_len as u64)?;
        if !table_complete {
            return Err("section table extends past end of file".into());
        }
        let shdr_size = if class64 { 64usize } else { 40usize };
        for index in 0..bounds.section_entries {
            let at = (index as usize).saturating_mul(shdr_size);
            let Some(entry) = table.get(at..at + shdr_size) else {
                return Err("section table extends past end of file".into());
            };
            let Some(section) = parse_section(entry, class64) else {
                return Err("section entry extends past end of file".into());
            };
            sections.push(section);
        }
    }
    let section_by_type = |wanted: u32| sections.iter().find(|s| s.section_type == wanted);
    let stride = if class64 { 24u64 } else { 16u64 };
    let dynsym_section = section_by_type(elf::SHT_DYNSYM);
    let (dynsym, dynsym_span, dynsym_table) = match dynsym_section {
        None => (Vec::new(), (0, 0), RangedTable::Absent),
        Some(section) => {
            if section.entry_size != 0 && section.entry_size != stride {
                return Err("dynamic symbol entry size mismatch".into());
            }
            fetch_span(&mut read_at, Some((section.offset, section.size)))?
        }
    };
    let strtab_span_of = |section: &RangedSection| {
        sections
            .get(section.link as usize)
            .map(|linked| (linked.offset, linked.size))
    };
    let (dynstr, dynstr_span, dynstr_table) = match dynsym_section.and_then(strtab_span_of) {
        None if dynsym_section.is_none() => (Vec::new(), (0, 0), RangedTable::Absent),
        None => return Err("dynamic symbol table links no string table".into()),
        Some(span) => fetch_span(&mut read_at, Some(span))?,
    };
    let symtab_section = section_by_type(elf::SHT_SYMTAB);
    let (symtab, symtab_span, symtab_table) = match symtab_section {
        None => (Vec::new(), (0, 0), RangedTable::Absent),
        Some(section) => {
            if section.entry_size != 0 && section.entry_size != stride {
                return Err("symbol entry size mismatch".into());
            }
            fetch_span(&mut read_at, Some((section.offset, section.size)))?
        }
    };
    let (symtab_strtab, symtab_strtab_span, symtab_strtab_table) =
        match symtab_section.and_then(strtab_span_of) {
            None if symtab_section.is_none() => (Vec::new(), (0, 0), RangedTable::Absent),
            None => return Err("symbol table links no string table".into()),
            Some(span) => fetch_span(&mut read_at, Some(span))?,
        };
    let (dynamic_bytes, _) = match dynamic_range {
        None => (Vec::new(), true),
        Some((off, len)) => fetch_range(&mut read_at, off, len, RANGED_DYNAMIC_BYTES)?,
    };
    let interp = match interp_range {
        None => Vec::new(),
        Some((off, len)) => {
            if len == 0 || len > MAX_INTERPRETER_BYTES as u64 {
                return Err(format!(
                    "PT_INTERP length {len} is outside 1..={MAX_INTERPRETER_BYTES}"
                ));
            }
            let (bytes, complete) = fetch_range(&mut read_at, off, len, len)?;
            if !complete {
                // The pin below tells a torn read from bytes claimed
                // past EOF; either way this fetch cannot complete.
                let _ = check_pin(file)?;
                return Err("malformed PT_INTERP file range".into());
            }
            bytes
        }
    };
    let _ = check_pin(file)?;
    // Short of a span with a matching pin claimed bytes past EOF —
    // corruption, exactly as the contiguous parse refuses
    // out-of-range tables. Over-cap spans stay truncated (doubt).
    for (bytes, (_, want)) in [
        (&dynsym, dynsym_span),
        (&dynstr, dynstr_span),
        (&symtab, symtab_span),
        (&symtab_strtab, symtab_strtab_span),
    ] {
        if (bytes.len() as u64) < want.min(RANGED_SYMBOL_SPAN_BYTES) {
            return Err("symbol table extends past end of file".into());
        }
    }
    Ok(RangedElf {
        class64,
        abi,
        loads,
        sections,
        dynamic_bytes,
        has_dynamic_segment: dynamic_range.is_some(),
        dynsym,
        dynsym_span,
        dynsym_table,
        dynstr,
        dynstr_span,
        dynstr_table,
        symtab,
        symtab_table,
        symtab_strtab,
        symtab_strtab_table,
        interp,
        executable_ranges,
    })
}

/// One parsed symbol: name offset, type/binding, section index and value.
struct RangedSymbol {
    name_off: u32,
    info: u8,
    shndx: u16,
    value: u64,
}

fn parse_symbol(entry: &[u8], class64: bool) -> Option<RangedSymbol> {
    if class64 {
        if entry.len() < 24 {
            return None;
        }
        Some(RangedSymbol {
            name_off: u32::from_le_bytes(entry[0..4].try_into().unwrap()),
            info: entry[4],
            shndx: u16::from_le_bytes(entry[6..8].try_into().unwrap()),
            value: u64::from_le_bytes(entry[8..16].try_into().unwrap()),
        })
    } else {
        if entry.len() < 16 {
            return None;
        }
        Some(RangedSymbol {
            name_off: u32::from_le_bytes(entry[0..4].try_into().unwrap()),
            info: entry[12],
            shndx: u16::from_le_bytes(entry[14..16].try_into().unwrap()),
            value: u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64,
        })
    }
}

/// `object`'s `is_definition`, over fetched bytes: not undefined and
/// not reserved (except the extended-index marker); functions,
/// objects and untyped symbols count, mapping symbols (`$`-prefixed
/// local untyped) do not — with an unreadable name counting as a
/// definition, exactly as the original (the caller faults the name
/// separately).
fn ranged_is_definition(symbol: &RangedSymbol, strings: &[u8]) -> bool {
    if symbol.shndx == elf::SHN_UNDEF
        || (symbol.shndx >= elf::SHN_LORESERVE && symbol.shndx != elf::SHN_XINDEX)
    {
        return false;
    }
    let symbol_type = symbol.info & 0xf;
    let bind = symbol.info >> 4;
    if symbol_type == elf::STT_NOTYPE && bind == elf::STB_LOCAL {
        let Ok(name) = ranged_name(symbol.name_off, strings) else {
            return true;
        };
        return !name.starts_with('$');
    }
    symbol_type == elf::STT_FUNC || symbol_type == elf::STT_OBJECT || symbol_type == elf::STT_NOTYPE
}

/// `object`'s NUL-and-UTF-8 name: bytes from the offset to the first
/// NUL inside the strings, valid UTF-8. Anything else faults the
/// walk, exactly as the original.
fn ranged_name(name_off: u32, strings: &[u8]) -> Result<&str, ()> {
    let at = name_off as usize;
    if at >= strings.len() {
        return Err(());
    }
    let end = strings[at..].iter().position(|byte| *byte == 0).ok_or(())?;
    std::str::from_utf8(&strings[at..at + end]).map_err(|_| ())
}

/// `file_offset` over ranged loads: the first segment in program
/// order whose memory range contains the address with the delta
/// inside its file range.
fn ranged_file_offset(loads: &[RangedLoad], address: u64) -> Option<u64> {
    loads.iter().find_map(|load| {
        let end = load.vaddr.checked_add(load.memsz)?;
        if !(load.vaddr..end).contains(&address) {
            return None;
        }
        let delta = address - load.vaddr;
        (delta < load.filesz).then(|| load.offset.checked_add(delta))?
    })
}

/// `load_memory_contains` over ranged loads: a PT_LOAD memory range
/// covering the whole `[address, end)`.
fn ranged_load_memory_contains(loads: &[RangedLoad], address: u64, end: u64) -> bool {
    loads.iter().any(|load| {
        load.vaddr <= address
            && load
                .vaddr
                .checked_add(load.memsz)
                .is_some_and(|segment_end| end <= segment_end)
    })
}

/// The exports walk over fetched bytes, mirroring
/// `exports_matching_in_object`: dynamic symbols in table order,
/// unreadable names fault, getter names record whatever their type,
/// wanted definitions translate (untranslatable ones fault), and the
/// match cap faults past it while the walk continues. Truncated
/// spans fault up front: found positives stay sound, misses doubt.
pub(crate) fn ranged_export_walk(ranged: &RangedElf, wanted: &[&str]) -> crate::elf::ExportWalk {
    let mut found = Vec::new();
    let mut getter_present = false;
    let mut witness_fault = ranged.dynsym_table == RangedTable::Truncated
        || ranged.dynstr_table == RangedTable::Truncated;
    let stride = if ranged.class64 { 24 } else { 16 };
    for entry in ranged.dynsym.chunks_exact(stride) {
        let Some(symbol) = parse_symbol(entry, ranged.class64) else {
            witness_fault = true;
            continue;
        };
        let Ok(name) = ranged_name(symbol.name_off, &ranged.dynstr) else {
            witness_fault = true;
            continue;
        };
        if name == "C_GetInterface" || name == "C_GetInterfaceList" {
            getter_present = true;
        }
        if !wanted.contains(&name) || !ranged_is_definition(&symbol, &ranged.dynstr) {
            continue;
        }
        if let Some(offset) = ranged_file_offset(&ranged.loads, symbol.value) {
            if found.len() >= MAX_EXPORT_MATCHES {
                witness_fault = true;
            } else {
                found.push((name.to_string(), offset));
            }
        } else {
            witness_fault = true;
        }
    }
    crate::elf::ExportWalk {
        exports: found,
        getter_present,
        witness_fault,
    }
}

/// `defined_symbol` over fetched bytes: dynamic then static symbols
/// in table order, first file-offset translation wins, differing
/// duplicates refuse. A truncated static table walks what's there;
/// the caller doubts the miss through `defined_complete`.
pub(crate) fn ranged_defined_symbol(
    ranged: &RangedElf,
    name: &str,
) -> Result<Option<SymbolFact>, String> {
    let stride = if ranged.class64 { 24 } else { 16 };
    let mut found = None;
    for (table, strings) in [
        (&ranged.dynsym, &ranged.dynstr),
        (&ranged.symtab, &ranged.symtab_strtab),
    ] {
        for entry in table.chunks_exact(stride) {
            let Some(symbol) = parse_symbol(entry, ranged.class64) else {
                continue;
            };
            if ranged_name(symbol.name_off, strings) != Ok(name)
                || !ranged_is_definition(&symbol, strings)
            {
                continue;
            }
            let Some(file_offset) = ranged_file_offset(&ranged.loads, symbol.value) else {
                continue;
            };
            let fact = SymbolFact {
                virtual_address: symbol.value,
                file_offset,
            };
            match found {
                None => found = Some(fact),
                Some(previous) if previous == fact => {}
                Some(_) => {
                    return Err(format!(
                        "ELF contains duplicate definitions of symbol {name:?}"
                    ));
                }
            }
        }
    }
    Ok(found)
}

/// `defined_symbol_virtual_address` over fetched bytes: like
/// `ranged_defined_symbol` but the complete value must lie in
/// `PT_LOAD` memory (zero-filled BSS accepted).
pub(crate) fn ranged_defined_symbol_virtual_address(
    ranged: &RangedElf,
    name: &str,
    size: usize,
) -> Result<Option<u64>, String> {
    let size = u64::try_from(size).map_err(|_| "symbol size does not fit u64")?;
    let stride = if ranged.class64 { 24 } else { 16 };
    let mut found = None;
    for (table, strings) in [
        (&ranged.dynsym, &ranged.dynstr),
        (&ranged.symtab, &ranged.symtab_strtab),
    ] {
        for entry in table.chunks_exact(stride) {
            let Some(symbol) = parse_symbol(entry, ranged.class64) else {
                continue;
            };
            if ranged_name(symbol.name_off, strings) != Ok(name)
                || !ranged_is_definition(&symbol, strings)
            {
                continue;
            }
            let address = symbol.value;
            let end = address
                .checked_add(size)
                .ok_or_else(|| format!("symbol {name:?} memory range overflows u64"))?;
            if !ranged_load_memory_contains(&ranged.loads, address, end) {
                continue;
            }
            match found {
                None => found = Some(address),
                Some(previous) if previous == address => {}
                Some(_) => {
                    return Err(format!(
                        "ELF contains duplicate definitions of symbol {name:?}"
                    ));
                }
            }
        }
    }
    Ok(found)
}

/// Section/dynamic agreement over fetched ranges: the same
/// [`dynamic_symbol_views_agree`] the contiguous path runs, with
/// hash bytes read at their offsets. The spans are the original
/// section claims (not the fetched bytes): truncated spans fault
/// the walk separately, so the agreement compares claims to claims.
pub(crate) fn ranged_dynamic_agreement(
    ranged: &RangedElf,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> bool {
    let loads: Vec<(u64, u64, u64)> = ranged
        .loads
        .iter()
        .map(|load| (load.vaddr, load.offset, load.filesz))
        .collect();
    let span_of = |wanted: u32| {
        ranged
            .sections
            .iter()
            .find(|section| section.section_type == wanted)
            .map(|section| (section.offset, section.size))
    };
    dynamic_symbol_views_agree(
        &loads,
        SymbolViewSpans {
            dynsym: ranged.dynsym_span,
            strtab: ranged.dynstr_span,
            hash: span_of(elf::SHT_HASH),
            gnu_hash: span_of(elf::SHT_GNU_HASH),
        },
        &ranged.dynamic_bytes,
        ranged.class64,
        read_at,
    )
}

/// Whether defined-symbol answers over these ranges are complete:
/// every present table fetched whole. Absent tables are complete
/// (nothing to see); truncated ones are not.
pub(crate) fn ranged_defined_complete(ranged: &RangedElf) -> bool {
    for table in [
        ranged.dynsym_table,
        ranged.dynstr_table,
        ranged.symtab_table,
        ranged.symtab_strtab_table,
    ] {
        if table == RangedTable::Truncated {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::{Object as _, ObjectSymbol as _};
    use std::os::unix::fs::FileExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn plain_reader(file: &std::fs::File, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
        file.read_at(bytes, offset)
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "p11scope-ranged-{}-{}-{name}",
            std::process::id(),
            id
        ))
    }

    #[test]
    fn fetch_decodes_a_real_object() {
        let file = std::fs::File::open("/bin/true").unwrap();
        let ranged = fetch_ranged_elf(&file, plain_reader).unwrap();
        assert!(ranged.class64);
        assert_eq!(ranged.abi, ElfAbi::Lp64);
        assert!(!ranged.loads.is_empty());
        assert!(!ranged.sections.is_empty());
        assert!(!ranged.dynamic_bytes.is_empty());
        assert_eq!(ranged.dynsym_table, RangedTable::Complete);
        assert!(!ranged.dynsym.is_empty());
        assert_eq!(ranged.dynstr_table, RangedTable::Complete);
        assert!(!ranged.executable_ranges.is_empty());
        assert!(ranged_defined_complete(&ranged));
        // The interpreter is the loader path, fetched whole.
        assert!(!ranged.interp.is_empty());
    }

    #[test]
    fn ranged_walks_match_object_on_real_files() {
        // The mirror proof: every ranged walk agrees with the
        // `object`-based original over real binaries, across defined
        // and undefined dynamic symbols plus static ones.
        for path in ["/bin/true", "/bin/sh"] {
            let bytes = std::fs::read(path).unwrap();
            let object = crate::elf::classified_object(&bytes).unwrap().0;
            let names: Vec<String> = object
                .dynamic_symbols()
                .chain(object.symbols())
                .filter_map(|symbol| symbol.name().ok().map(str::to_string))
                .take(200)
                .collect();
            let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
            let file = std::fs::File::open(path).unwrap();
            let ranged = fetch_ranged_elf(&file, plain_reader).unwrap();
            let expected = crate::elf::exports_matching_in_object(&object, &wanted);
            let seen = ranged_export_walk(&ranged, &wanted);
            assert_eq!(seen.exports, expected.exports, "{path}: exports");
            assert_eq!(
                seen.getter_present, expected.getter_present,
                "{path}: getter"
            );
            assert_eq!(
                seen.witness_fault, expected.witness_fault,
                "{path}: witness fault"
            );
            let snapshot = crate::elf::ElfSnapshot::read(&file).unwrap();
            for name in names.iter().take(50) {
                assert_eq!(
                    ranged_defined_symbol(&ranged, name).unwrap(),
                    snapshot.defined_symbol(name).unwrap(),
                    "{path}: defined {name}"
                );
                assert_eq!(
                    ranged_defined_symbol_virtual_address(&ranged, name, 8).unwrap(),
                    snapshot.defined_symbol_virtual_address(name, 8).unwrap(),
                    "{path}: address {name}"
                );
            }
            let missing = "no_such_symbol_xyz_ranged";
            assert_eq!(
                ranged_defined_symbol(&ranged, missing).unwrap(),
                None,
                "{path}: missing is None"
            );
            let object_ranges =
                crate::elf::validated_segment_ranges(&object, bytes.len() as u64).unwrap();
            assert_eq!(ranged.executable_ranges, object_ranges, "{path}: ranges");
        }
    }

    #[test]
    fn fetch_refuses_corrupt_headers() {
        let path = scratch("corrupt");
        std::fs::write(&path, [0x7fu8, b'E', b'L', b'F']).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert!(fetch_ranged_elf(&file, plain_reader).is_err());
        std::fs::remove_file(&path).unwrap();
        // Big-endian and machine-mismatched headers refuse like the
        // contiguous gate.
        for mutate in [
            |header: &mut [u8]| header[5] = 2,
            |header: &mut [u8]| header[18] = 8,
        ] {
            let mut bytes = std::fs::read("/bin/true").unwrap();
            mutate(&mut bytes);
            let path = scratch("corrupt");
            std::fs::write(&path, &bytes).unwrap();
            let file = std::fs::File::open(&path).unwrap();
            assert!(fetch_ranged_elf(&file, plain_reader).is_err());
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn over_cap_spans_truncate_into_doubt() {
        // A 1 GiB dynsym claim fetches the capped prefix and faults
        // the walk; a section table past EOF refuses.
        let mut bytes = std::fs::read("/bin/true").unwrap();
        let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
        let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
        let mut dynsym = None;
        for index in 0..shnum {
            let at = shoff + index * 64;
            if u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) == elf::SHT_DYNSYM {
                dynsym = Some(at);
                break;
            }
        }
        let at = dynsym.expect("a dynsym section");
        bytes[at + 32..at + 40].copy_from_slice(&(1024 * 1024 * 1024u64).to_le_bytes());
        let path = scratch("wide");
        std::fs::write(&path, &bytes).unwrap();
        // Sparse-room past the cap: the span is over-cap, not past
        // EOF, so the fetch truncates instead of refusing corrupt.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(100 * 1024 * 1024)
            .unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let ranged = fetch_ranged_elf(&file, plain_reader).unwrap();
        assert_eq!(ranged.dynsym_table, RangedTable::Truncated);
        assert_eq!(ranged.dynsym.len() as u64, RANGED_SYMBOL_SPAN_BYTES);
        assert!(!ranged_defined_complete(&ranged));
        let walk = ranged_export_walk(&ranged, &["main"]);
        assert!(walk.witness_fault, "a truncated span faults");
        std::fs::remove_file(&path).unwrap();

        // A section table wholly past EOF refuses (corrupt), exactly
        // as the contiguous parse refuses out-of-range tables.
        let mut bytes = std::fs::read("/bin/true").unwrap();
        bytes[40..48].copy_from_slice(&(1024 * 1024 * 1024u64).to_le_bytes());
        let path = scratch("past-eof");
        std::fs::write(&path, &bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert!(fetch_ranged_elf(&file, plain_reader).is_err());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn ranged_agreement_matches_the_verifier_on_real_files() {
        // The same agreement core answers identically over fetched
        // ranges and over contiguous bytes.
        for path in ["/bin/true", "/bin/sh"] {
            let bytes = std::fs::read(path).unwrap();
            let file = std::fs::File::open(path).unwrap();
            let ranged = fetch_ranged_elf(&file, plain_reader).unwrap();
            let read_at = |off: u64, len: usize| {
                let at = usize::try_from(off).ok()?;
                bytes.get(at..at.checked_add(len)?).map(<[u8]>::to_vec)
            };
            assert_eq!(
                ranged_dynamic_agreement(&ranged, &read_at),
                crate::elf::exports_proof_within_prefix(&bytes),
                "{path}: agreement parity"
            );
        }
    }

    #[test]
    fn fetch_refuses_a_file_changed_mid_fetch() {
        // Growth between the pin and the last range refuses as torn
        // instead of mixing generations.
        let path = scratch("torn");
        std::fs::write(&path, std::fs::read("/bin/true").unwrap()).unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let grown = std::cell::Cell::new(false);
        let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            let read = file.read_at(bytes, offset)?;
            if !grown.get() && offset > 0 {
                grown.set(true);
                file.set_len(100 * 1024 * 1024 * 1024).unwrap();
            }
            Ok(read)
        };
        let error = fetch_ranged_elf(&file, &mut reader).unwrap_err();
        assert!(grown.get(), "the growth landed mid-fetch");
        assert!(
            error.contains("changed during read"),
            "a torn fetch names itself: {error}"
        );
        std::fs::remove_file(&path).unwrap();
    }
}
