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
    ElfAbi, ElfHeaderLayout, MAX_DT_NEEDED_ENTRIES, MAX_DT_NEEDED_NAME_BYTES,
    MAX_DT_NEEDED_TOTAL_BYTES, MAX_DYNAMIC_ENTRIES_SCANNED, MAX_EXPORT_DUPLICATES_PER_NAME,
    MAX_INTERPRETER_BYTES, SymbolFact, SymbolViewSpans, dynamic_symbol_views_agree,
    elf_header_layout, section_table_range, section0_location, table_bounds_from_header,
};
use crate::io_capped::loop_read_capped_at;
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
/// The walk fields (type, location, link, stride) plus the raw-scan
/// containment fields (name, flags, address), all parsed from the
/// already-fetched table bytes — no extra I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RangedSection {
    pub section_type: u32,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub entry_size: u64,
    pub name: u32,
    pub flags: u64,
    pub addr: u64,
    pub info: u32,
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
    /// Fetch completeness of the dynamic array: absent without the
    /// segment, truncated past the dynamic cap (doubt), complete
    /// otherwise. Short of a complete claim with a matching pin is
    /// corruption, refused at the end of the fetch with the spans.
    pub dynamic_table: RangedTable,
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
    /// The section-name string table for the raw-scan GOT checks:
    /// absent when no name table is named (the checks match nothing,
    /// exactly like the contiguous empty slice), truncated past the
    /// span cap, short of the claim, or unresolvable with sections
    /// present (the raw-scan fast path declines to the contiguous
    /// fallback on any of them).
    pub shstrtab: Vec<u8>,
    pub shstrtab_table: RangedTable,
    /// Header carriers for the raw-scan mirror: the ELF/program
    /// header extents, the program count the work charge counts, and
    /// the pinned file length the extent checks compare against.
    pub ehdr_len: u64,
    pub phoff: u64,
    pub phdr_bytes: u64,
    pub phnum: u64,
    pub file_len: u64,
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
    buf: &mut [u8],
    offset: u64,
) -> Result<usize, String> {
    let (done, error) = loop_read_capped_at(buf, offset, &mut *reader);
    match error {
        None => Ok(done),
        Some(error) => Err(format!("read failed: {error}")),
    }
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
            name: half(0),
            flags: word(8),
            addr: word(16),
            info: half(44),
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
            name: half(0),
            flags: u64::from(half(8)),
            addr: word(12),
            info: half(28),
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
    // `object` refuses a nonzero table with a wrong entry size —
    // including a zero size with extended counts naming entries —
    // while an empty table accepts any size. Extended counts that
    // name no section 0 refuse like the contiguous overflow errors.
    if phoff != 0 {
        let e_phnum = half_at(&ehdr, layout.o_phnum).unwrap_or(0);
        let raw_phnum = if e_phnum != 0xffff {
            e_phnum
        } else if let Some(zero) = section0.as_deref() {
            u32::from_le_bytes(
                zero.get(layout.o_info..layout.o_info + 4)
                    .and_then(|slice| slice.try_into().ok())
                    .unwrap_or([0u8; 4]),
            ) as u64
        } else {
            return Err("program entry size mismatch".into());
        };
        if raw_phnum != 0 && phentsize != phdr_size {
            return Err("program entry size mismatch".into());
        }
    }
    let shoff = word_at(&ehdr, layout.o_shoff, w_size).unwrap_or(0);
    if shoff != 0 {
        let shentsize = half_at(&ehdr, layout.o_shentsize).unwrap_or(0);
        let shdr_size = if class64 { 64u64 } else { 40u64 };
        let e_shnum = half_at(&ehdr, layout.o_shnum).unwrap_or(0);
        let raw_shnum = if e_shnum != 0 {
            e_shnum
        } else if let Some(zero) = section0.as_deref() {
            word_at(zero, layout.o_size, w_size).unwrap_or(0)
        } else {
            return Err("section entry size mismatch".into());
        };
        if raw_shnum != 0 && shentsize != shdr_size {
            return Err("section entry size mismatch".into());
        }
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
        // A null link names no strings (the contiguous empty
        // table), even if section 0 itself claims a span.
        if section.link == 0 {
            return Some((0, 0));
        }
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
    // The section-name table for the raw-scan GOT checks, resolved
    // like `object`'s section-strings index: none named (or none
    // resolvable) walks empty; an extended index reads section 0's
    // link. A no-data section walks empty too. Over-cap and short
    // spans truncate into the contiguous fallback (the contiguous
    // empty-slice verdict decides there), never into an error here.
    let shstrndx = half_at(&ehdr, layout.o_shstrndx).unwrap_or(0);
    let shstrtab_index = if shstrndx == 0 {
        None
    } else if shstrndx == 0xffff {
        sections.first().and_then(|zero| {
            let link = zero.link;
            (link != 0 && (link as usize) < sections.len()).then_some(link as usize)
        })
    } else {
        ((shstrndx as usize) < sections.len()).then_some(shstrndx as usize)
    };
    let (shstrtab, _shstrtab_span, shstrtab_table) = match shstrtab_index
        .and_then(|index| sections.get(index))
        .filter(|section| section.section_type != elf::SHT_NOBITS)
        .map(|section| (section.offset, section.size))
    {
        None if !sections.is_empty() && shstrtab_index.is_none() => {
            // No resolvable name table with sections present: the
            // span marks truncated and the raw-scan gate declines to
            // the contiguous fallback, which walks with empty names.
            // Decline-before-walk is defense in depth (the oracle
            // pins the equivalence either way); typeless R1f
            // consumers never read the name table.
            (Vec::new(), (0, 0), RangedTable::Truncated)
        }
        None => (Vec::new(), (0, 0), RangedTable::Absent),
        Some(span @ (off, len)) => {
            if off.checked_add(len).is_none() {
                (Vec::new(), span, RangedTable::Truncated)
            } else {
                fetch_span(&mut read_at, Some(span))?
            }
        }
    };
    let (dynamic_bytes, dynamic_complete) = match dynamic_range {
        None => (Vec::new(), true),
        Some((off, len)) => fetch_range(&mut read_at, off, len, RANGED_DYNAMIC_BYTES)?,
    };
    let dynamic_len = dynamic_range.map(|(_, len)| len).unwrap_or(0);
    let dynamic_table = match dynamic_range {
        None => RangedTable::Absent,
        Some((_, len)) if len > RANGED_DYNAMIC_BYTES => RangedTable::Truncated,
        Some(_) if dynamic_complete => RangedTable::Complete,
        // Short of the claim: torn or corrupt — the pin below
        // decides, with the symbol spans.
        Some(_) => RangedTable::Complete,
    };
    let dynamic_short =
        dynamic_range.is_some() && dynamic_len <= RANGED_DYNAMIC_BYTES && !dynamic_complete;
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
    if dynamic_short {
        return Err("dynamic segment extends past end of file".into());
    }
    Ok(RangedElf {
        class64,
        abi,
        loads,
        sections,
        dynamic_bytes,
        has_dynamic_segment: dynamic_range.is_some(),
        dynamic_table,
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
        shstrtab,
        shstrtab_table,
        ehdr_len: layout.ehdr as u64,
        phoff,
        phdr_bytes: phnum.saturating_mul(phdr_size),
        phnum,
        file_len,
    })
}

/// Whether the raw-scan mirror may decide this fetch: every table
/// it reads is complete or absent, and every `object`-parse refusal
/// the fetch does not itself encode already agrees (symbol sizes a
/// multiple of their stride, string links null-or-`STRTAB`,
/// extended-index and relocation sections exactly parseable). Any
/// doubt declines the fast path into the contiguous fallback, so the
/// mirror only ever decides files whose contiguous verdict it
/// reproduces exactly.
pub(crate) fn ranged_complete_for_raw_scan(ranged: &RangedElf) -> bool {
    if ![
        ranged.dynsym_table,
        ranged.dynstr_table,
        ranged.dynamic_table,
        ranged.shstrtab_table,
    ]
    .iter()
    .all(|table| matches!(table, RangedTable::Absent | RangedTable::Complete))
    {
        return false;
    }
    let stride = if ranged.class64 { 24u64 } else { 16u64 };
    // The contiguous symbol parse refuses a size that is not a whole
    // number of entries; the fetch walks what's there.
    if !ranged.dynsym_span.1.is_multiple_of(stride) {
        return false;
    }
    if ranged.symtab_table == RangedTable::Complete
        && !(ranged.symtab.len() as u64).is_multiple_of(stride)
    {
        return false;
    }
    let section_index = |wanted: u32| {
        ranged
            .sections
            .iter()
            .position(|s| s.section_type == wanted)
    };
    // The contiguous strings parse refuses a non-string linked
    // table; the fetch reads any linked span.
    for wanted in [elf::SHT_DYNSYM, elf::SHT_SYMTAB] {
        let Some(at) = section_index(wanted) else {
            continue;
        };
        let link = ranged.sections[at].link as usize;
        if link != 0
            && ranged
                .sections
                .get(link)
                .is_none_or(|linked| linked.section_type != elf::SHT_STRTAB)
        {
            return false;
        }
    }
    let dynsym_idx = section_index(elf::SHT_DYNSYM);
    let symtab_idx = section_index(elf::SHT_SYMTAB).unwrap_or(0);
    // Extended-index sections linked to either parsed symbol table
    // must parse exactly (whole words within the file); anything
    // else refuses contiguously.
    for section in &ranged.sections {
        if section.section_type != elf::SHT_SYMTAB_SHNDX {
            continue;
        }
        let link = section.link as usize;
        if Some(link) != dynsym_idx && link != symtab_idx {
            continue;
        }
        let parseable = section.section_type != elf::SHT_NOBITS
            && section.size % 4 == 0
            && section
                .offset
                .checked_add(section.size)
                .is_some_and(|end| end <= ranged.file_len);
        if !parseable {
            return false;
        }
    }
    // Relocation sections against the parsed symbol table refuse on a
    // bad target exactly like the contiguous relocation mapping.
    for section in &ranged.sections {
        let kind = section.section_type;
        if kind != elf::SHT_REL && kind != elf::SHT_RELA && kind != elf::SHT_CREL {
            continue;
        }
        if section.link as usize != symtab_idx {
            continue;
        }
        let info = section.info as usize;
        if info == 0 {
            continue;
        }
        let Some(target) = ranged.sections.get(info) else {
            return false;
        };
        let target_kind = target.section_type;
        if target_kind == elf::SHT_REL
            || target_kind == elf::SHT_RELA
            || target_kind == elf::SHT_CREL
        {
            return false;
        }
    }
    true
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
    let mut duplicate_flood = false;
    let mut witness_fault = ranged.dynsym_table == RangedTable::Truncated
        || ranged.dynstr_table == RangedTable::Truncated;
    let mut twins: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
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
            let twins = twins.entry(name).or_insert(0);
            *twins += 1;
            if *twins > MAX_EXPORT_DUPLICATES_PER_NAME {
                duplicate_flood = true;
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
        duplicate_flood,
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

/// Whether an exports answer walked from these ranges is
/// authoritative: the exact mirror of the contiguous prefix rule.
/// Truncated spans and faulted walks doubt; without a dynamic segment
/// the loader resolves nothing further, so a clean miss is a certain
/// negative. A dynamic segment without a symbol table doubts: the
/// loader resolves dynamic symbols without sections (stripped
/// libraries still load), so the section-driven miss cannot clear —
/// and without a section view there is nothing for agreement to
/// check. Otherwise the section view must agree with the
/// dynamic-segment view.
pub(crate) fn ranged_exports_authoritative(
    ranged: &RangedElf,
    agree: bool,
    witness_fault: bool,
) -> bool {
    let whole = !matches!(ranged.dynsym_table, RangedTable::Truncated)
        && !matches!(ranged.dynstr_table, RangedTable::Truncated);
    let dynsym_present = !matches!(ranged.dynsym_table, RangedTable::Absent);
    if !whole || witness_fault {
        false
    } else if !ranged.has_dynamic_segment {
        true
    } else if !dynsym_present {
        false
    } else {
        agree
    }
}

/// DT_NEEDED names from fetched ranges: the dynamic array's
/// `DT_NEEDED` entries resolved against the fetched dynamic
/// strings. Runs only when the section and dynamic views agree —
/// the agreement establishes the fetched strings ARE the loader's
/// `DT_STRTAB` — so a decoy string table refuses instead of naming
/// decoy libraries. Every allocation mirrors the contiguous caps
/// with the same messages: scanned entries, kept names, each name's
/// length, and their total, plus UTF-8. Over-cap tables refuse with
/// the table-cap family's named reasons; a short dynamic array never
/// reaches here (the fetch refuses it as corrupt).
pub(crate) fn needed_libraries_in_ranged(
    ranged: &RangedElf,
    agree: bool,
) -> Result<Vec<String>, String> {
    if !ranged.has_dynamic_segment {
        return Ok(Vec::new());
    }
    if !agree {
        return Err(
            "scattered proof only: the section and dynamic-segment views disagree; needed libraries are unproven"
                .to_string(),
        );
    }
    if ranged.dynamic_table == RangedTable::Truncated {
        return Err(format!(
            "ELF dynamic table is past the {RANGED_DYNAMIC_BYTES}-byte cap; needed libraries are unproven"
        ));
    }
    if ranged.dynstr_table == RangedTable::Truncated {
        return Err(format!(
            "ELF dynamic-string table is past the {RANGED_SYMBOL_SPAN_BYTES}-byte span cap; needed libraries are unproven"
        ));
    }
    if ranged.dynstr_table != RangedTable::Complete {
        return Err("invalid DT_NEEDED string".to_string());
    }
    let entry_size = if ranged.class64 { 16usize } else { 8usize };
    if !ranged.dynamic_bytes.len().is_multiple_of(entry_size) {
        return Err("invalid ELF dynamic table".to_string());
    }
    let mut needed = Vec::new();
    let mut scanned = 0usize;
    let mut total_name_bytes = 0usize;
    for chunk in ranged.dynamic_bytes.chunks_exact(entry_size) {
        scanned += 1;
        if scanned > MAX_DYNAMIC_ENTRIES_SCANNED {
            return Err(format!(
                "ELF dynamic table exceeds {MAX_DYNAMIC_ENTRIES_SCANNED} entries"
            ));
        }
        let (tag, value) = if ranged.class64 {
            (
                i64::from_le_bytes(chunk[0..8].try_into().unwrap()),
                u64::from_le_bytes(chunk[8..16].try_into().unwrap()),
            )
        } else {
            (
                i32::from_le_bytes(chunk[0..4].try_into().unwrap()) as i64,
                u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as u64,
            )
        };
        if tag != elf::DT_NEEDED {
            continue;
        }
        if needed.len() >= MAX_DT_NEEDED_ENTRIES {
            return Err(format!("DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}"));
        }
        let at = usize::try_from(value).map_err(|_| "invalid DT_NEEDED string".to_string())?;
        let tail = ranged
            .dynstr
            .get(at..)
            .ok_or_else(|| "invalid DT_NEEDED string".to_string())?;
        let end = tail
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| "invalid DT_NEEDED string".to_string())?;
        let bytes = &tail[..end];
        if bytes.len() > MAX_DT_NEEDED_NAME_BYTES {
            return Err(format!(
                "DT_NEEDED name exceeds {MAX_DT_NEEDED_NAME_BYTES} bytes"
            ));
        }
        total_name_bytes = total_name_bytes.saturating_add(bytes.len());
        if total_name_bytes > MAX_DT_NEEDED_TOTAL_BYTES {
            return Err(format!(
                "DT_NEEDED names exceed {MAX_DT_NEEDED_TOTAL_BYTES} bytes total"
            ));
        }
        let name = std::str::from_utf8(bytes)
            .map_err(|_| "DT_NEEDED name is not valid UTF-8".to_string())?;
        needed.push(name.to_string());
    }
    Ok(needed)
}

/// Fetch plus agreement in one call: the ranges, with whether the
/// section and dynamic-segment views agree. The agreement's hash
/// reads run through the same `reader`, clamped to tiny fixed sizes
/// (the agreement logic asks for 4 to 16 bytes), looped over short
/// reads, interrupts retried, any failure doubting.
pub(crate) fn fetch_ranged_elf_with_agreement(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<(RangedElf, bool), String> {
    use std::cell::RefCell;
    let reader = RefCell::new(reader);
    let ranged = fetch_ranged_elf(file, |file, bytes, offset| {
        reader.borrow_mut()(file, bytes, offset)
    })?;
    let read_at = |offset: u64, len: usize| -> Option<Vec<u8>> {
        agreement_probe_at(file, offset, len, &reader)
    };
    let agree = ranged_dynamic_agreement(&ranged, &read_at);
    Ok((ranged, agree))
}

/// One agreement hash read: at most 64 bytes through the shared
/// capped loop, so a hostile reader fails the probe instead of
/// spinning the agreement. Short reads truncate; any error doubts.
fn agreement_probe_at(
    file: &std::fs::File,
    offset: u64,
    len: usize,
    reader: &std::cell::RefCell<
        impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    >,
) -> Option<Vec<u8>> {
    let len = len.min(64);
    let mut bytes = vec![0u8; len];
    let (done, error) = loop_read_capped_at(&mut bytes, offset, |slot, at| {
        reader.borrow_mut()(file, slot, at)
    });
    if error.is_some() {
        return None;
    }
    bytes.truncate(done);
    Some(bytes)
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

    /// The ranged fetch reads positioned, never a mapping (see the
    /// entry-body pin in `elf.rs`).
    #[test]
    fn ranged_fetch_reads_positioned_never_a_mapping() {
        let source = include_str!("ranged.rs");
        for entry in [
            "fn fetch_ranged_elf(",
            "fn fetch_ranged_elf_with_agreement(",
        ] {
            let body = source
                .split_once(entry)
                .unwrap_or_else(|| panic!("the entry keeps its name: {entry}"))
                .1
                .split_once("\n}\n")
                .expect("top-level fns close at column 0")
                .0;
            for token in ["memmap2", "Mmap", "Mmap::map"] {
                assert!(
                    !body.contains(token),
                    "the {entry} body must not map: found {token:?}"
                );
            }
        }
    }

    /// DT_NEEDED names resolve against the agreed strings with the
    /// contiguous caps and messages; disagreement and over-cap
    /// tables refuse instead of naming decoy libraries.
    #[test]
    fn ranged_needed_libraries_mirror_the_contiguous_caps() {
        fn ranged(dynamic: Vec<u8>, dynstr: Vec<u8>) -> RangedElf {
            RangedElf {
                class64: true,
                abi: ElfAbi::Lp64,
                loads: Vec::new(),
                sections: Vec::new(),
                dynamic_bytes: dynamic,
                has_dynamic_segment: true,
                dynamic_table: RangedTable::Complete,
                dynsym: Vec::new(),
                dynsym_span: (0, 0),
                dynsym_table: RangedTable::Absent,
                dynstr,
                dynstr_span: (0, 0),
                dynstr_table: RangedTable::Complete,
                symtab: Vec::new(),
                symtab_table: RangedTable::Absent,
                symtab_strtab: Vec::new(),
                symtab_strtab_table: RangedTable::Absent,
                interp: Vec::new(),
                executable_ranges: Vec::new(),
                shstrtab: Vec::new(),
                shstrtab_table: RangedTable::Absent,
                ehdr_len: 64,
                phoff: 64,
                phdr_bytes: 0,
                phnum: 0,
                file_len: 0,
            }
        }
        fn entry(tag: i64, value: u64) -> Vec<u8> {
            let mut bytes = tag.to_le_bytes().to_vec();
            bytes.extend_from_slice(&value.to_le_bytes());
            bytes
        }
        let dynamic = [
            entry(1, 1),  // DT_NEEDED -> "libdep.so"
            entry(1, 11), // DT_NEEDED -> "libother.so"
            entry(0, 0),
        ]
        .concat();
        let dynstr = b"\0libdep.so\0libother.so\0".to_vec();
        assert_eq!(
            needed_libraries_in_ranged(&ranged(dynamic.clone(), dynstr.clone()), true).unwrap(),
            ["libdep.so", "libother.so"]
        );
        // Disagreement names decoy libraries nothing.
        let error = needed_libraries_in_ranged(&ranged(dynamic.clone(), dynstr.clone()), false)
            .unwrap_err();
        assert!(error.contains("disagree"), "decoys refuse: {error}");
        // A truncated string table refuses with the span-cap family.
        let mut truncated = ranged(dynamic.clone(), dynstr.clone());
        truncated.dynstr_table = RangedTable::Truncated;
        let error = needed_libraries_in_ranged(&truncated, true).unwrap_err();
        assert!(
            error.starts_with("ELF dynamic-string table is "),
            "truncation is a table-cap refusal: {error}"
        );
        // The contiguous caps and messages, byte for byte.
        let flood = (0..MAX_DT_NEEDED_ENTRIES + 1)
            .flat_map(|_| entry(1, 1))
            .collect::<Vec<_>>();
        let error = needed_libraries_in_ranged(&ranged(flood, dynstr.clone()), true).unwrap_err();
        assert_eq!(
            error,
            format!("DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}")
        );
        let long = vec![b'x'; MAX_DT_NEEDED_NAME_BYTES + 1];
        let mut dynstr = b"\0".to_vec();
        dynstr.extend_from_slice(&long);
        dynstr.push(0);
        let error = needed_libraries_in_ranged(&ranged(entry(1, 1), dynstr), true).unwrap_err();
        assert_eq!(
            error,
            format!("DT_NEEDED name exceeds {MAX_DT_NEEDED_NAME_BYTES} bytes")
        );
        assert_eq!(
            needed_libraries_in_ranged(&ranged(vec![0u8; 7], b"\0libdep.so\0".to_vec()), true)
                .unwrap_err(),
            "invalid ELF dynamic table"
        );
    }

    #[test]
    fn ranged_fetch_fails_a_hundred_first_consecutive_interrupts() {
        // Valid bytes wait behind the storm: without the budget the
        // fetch reads through and succeeds, so a removed counter
        // fails here instead of hanging.
        let file = std::fs::File::open("/bin/true").unwrap();
        let mut faults = 101u32;
        let error = fetch_ranged_elf(&file, |file, bytes, offset| {
            if faults > 0 {
                faults -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hostile",
                ));
            }
            file.read_at(bytes, offset)
        })
        .unwrap_err();
        assert!(
            error.contains("read failed"),
            "a hundred consecutive interrupts fail the fetch: {error}"
        );
    }

    #[test]
    fn loop_pread_pin_is_a_hundred_first_consecutive_interrupts() {
        let mut faults = 101u32;
        let mut reader = |bytes: &mut [u8], _: u64| {
            if faults > 0 {
                faults -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hostile",
                ));
            }
            bytes.fill(0xA5);
            Ok(bytes.len())
        };
        let error = loop_pread(&mut reader, &mut [0u8; 8], 0).unwrap_err();
        assert!(error.contains("read failed"), "the pin names it: {error}");
        // A hundred storms still read.
        let mut faults = 100u32;
        let mut reader = |bytes: &mut [u8], _: u64| {
            if faults > 0 {
                faults -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hostile",
                ));
            }
            bytes.fill(0xA5);
            Ok(bytes.len())
        };
        assert_eq!(loop_pread(&mut reader, &mut [0u8; 8], 0).unwrap(), 8);
    }

    #[test]
    fn agreement_probe_pin_is_a_hundred_first_consecutive_interrupts() {
        use std::cell::RefCell;
        let file = std::fs::File::open("/bin/true").unwrap();
        let mut faults = 101u32;
        let reader = RefCell::new(|file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            if faults > 0 {
                faults -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hostile",
                ));
            }
            file.read_at(bytes, offset)
        });
        assert!(
            agreement_probe_at(&file, 0, 16, &reader).is_none(),
            "the 101st consecutive interrupt doubts the probe"
        );
        // A hundred storms still probe.
        let mut faults = 100u32;
        let reader = RefCell::new(|file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            if faults > 0 {
                faults -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hostile",
                ));
            }
            file.read_at(bytes, offset)
        });
        assert!(
            agreement_probe_at(&file, 0, 16, &reader).is_some(),
            "a hundred interrupts still probe"
        );
    }

    #[test]
    fn ranged_export_walk_floods_past_the_per_name_bound() {
        fn walk_with_twins(twins: usize) -> crate::elf::ExportWalk {
            let mut dynsym = Vec::new();
            for _ in 0..twins {
                // st_name = 1 ("x"), FUNC|GLOBAL, shndx 1, value 0x1000.
                dynsym.extend_from_slice(&1u32.to_le_bytes());
                dynsym.push(0x12);
                dynsym.push(0);
                dynsym.extend_from_slice(&1u16.to_le_bytes());
                dynsym.extend_from_slice(&0x1000u64.to_le_bytes());
                dynsym.extend_from_slice(&0u64.to_le_bytes());
            }
            let ranged = RangedElf {
                class64: true,
                abi: ElfAbi::Lp64,
                loads: vec![RangedLoad {
                    vaddr: 0,
                    offset: 0,
                    filesz: 0x10000,
                    memsz: 0x10000,
                    flags: 5,
                }],
                sections: Vec::new(),
                dynamic_bytes: Vec::new(),
                has_dynamic_segment: false,
                dynamic_table: RangedTable::Absent,
                dynsym,
                dynsym_span: (0, 0),
                dynsym_table: RangedTable::Complete,
                dynstr: b"\0x\0".to_vec(),
                dynstr_span: (0, 0),
                dynstr_table: RangedTable::Complete,
                symtab: Vec::new(),
                symtab_table: RangedTable::Absent,
                symtab_strtab: Vec::new(),
                symtab_strtab_table: RangedTable::Absent,
                interp: Vec::new(),
                executable_ranges: Vec::new(),
                shstrtab: Vec::new(),
                shstrtab_table: RangedTable::Absent,
                ehdr_len: 64,
                phoff: 64,
                phdr_bytes: 0,
                phnum: 0,
                file_len: 0,
            };
            ranged_export_walk(&ranged, &["x"])
        }
        let kept = walk_with_twins(16);
        assert_eq!(kept.exports.len(), 16);
        assert!(!kept.duplicate_flood, "16 twins are within the bound");
        let flood = walk_with_twins(17);
        assert!(flood.duplicate_flood, "the 17th twin floods");
        assert!(flood.witness_fault, "a flood faults the witness too");
        assert_eq!(flood.exports.len(), 16, "the walk keeps the bound");
    }
}
