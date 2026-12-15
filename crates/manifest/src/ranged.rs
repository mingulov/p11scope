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
    ElfAbi, ElfHeaderLayout, MAX_INTERPRETER_BYTES, elf_header_layout, section_table_range,
    section0_location, table_bounds_from_header,
};
use crate::elf_hash::HashWorkBudget;
use crate::io_capped::loop_read_capped_at;
use object::elf;
use std::os::unix::fs::MetadataExt as _;

// The walks live in `ranged_walk`; the re-export keeps every
// caller's `crate::ranged::` path working. (The defined-side
// walkers stay unit-tested in `ranged_walk` until the defined-side
// dispatch lands, so they need no re-export.)
pub(crate) use crate::ranged_walk::{
    needed_libraries_in_ranged, ranged_dynamic_agreement, ranged_export_walk,
    ranged_exports_authoritative, ranged_found_exports_resolve,
};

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
pub(crate) fn loop_pread(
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
/// The size/timestamp pin bracketing one ranged proof: the file's
/// length plus its modification and change timestamps, taken before
/// the first read and re-checked after the last read the proof uses
/// — fetch, agreement and resolution alike. A move under the proof
/// refuses as torn instead of mixing generations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RangedPin {
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl RangedPin {
    pub(crate) fn open(file: &std::fs::File) -> Result<Self, String> {
        let metadata = file
            .metadata()
            .map_err(|error| format!("metadata failed: {error}"))?;
        if !metadata.file_type().is_file() {
            return Err("not a regular file".into());
        }
        Ok(RangedPin {
            len: metadata.len(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        })
    }

    /// Re-check the file against the opening pin: a move refuses as
    /// torn by name, else the current length (the fetch's corruption
    /// checks run only under a matching pin).
    pub(crate) fn check(&self, file: &std::fs::File) -> Result<u64, String> {
        let after = file
            .metadata()
            .map_err(|error| format!("metadata failed: {error}"))?;
        if after.len() != self.len
            || after.mtime() != self.mtime
            || after.mtime_nsec() != self.mtime_nsec
            || after.ctime() != self.ctime
            || after.ctime_nsec() != self.ctime_nsec
        {
            return Err("file changed during read; scattered proof unproven".into());
        }
        Ok(after.len())
    }
}

pub(crate) fn fetch_ranged_elf(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<RangedElf, String> {
    let pin = RangedPin::open(file)?;
    fetch_ranged_elf_inner(file, reader, &pin)
}

fn fetch_ranged_elf_inner(
    file: &std::fs::File,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    pin: &RangedPin,
) -> Result<RangedElf, String> {
    let mut read_at = |bytes: &mut [u8], offset: u64| reader(file, bytes, offset);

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
    let file_len = pin.check(file)?;
    let mut loads = Vec::new();
    let mut dynamic_range = None;
    let mut dynamic_vaddr = None;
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
            dynamic_vaddr = Some(load.vaddr);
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
    // The loader reads the dynamic array at `p_vaddr` through the
    // loads, never at `p_offset`: a segment whose address does not
    // land exactly on its file range inside one load names a
    // different array than the fetched bytes. Refuse the fetch so
    // no ranged consumer can certify the decoy view.
    if let (Some((offset, filesz)), Some(vaddr)) = (dynamic_range, dynamic_vaddr) {
        let triples: Vec<(u64, u64, u64)> = loads
            .iter()
            .map(|load| (load.vaddr, load.offset, load.filesz))
            .collect();
        if !crate::elf_agreement::loader_dynamic_segment_agrees(&triples, vaddr, offset, filesz) {
            return Err(
                "the dynamic segment's loader address disagrees with its file range; scattered proof unproven"
                    .to_string(),
            );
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
                let _ = pin.check(file)?;
                return Err("malformed PT_INTERP file range".into());
            }
            bytes
        }
    };
    let _ = pin.check(file)?;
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

/// Fetch plus agreement in one call: the ranges, with whether the
/// section and dynamic-segment views agree. The agreement's hash
/// reads run through the same `reader` at their exact bounded sizes
/// (headers, bucket/chain arrays, 4 KiB chain chunks), looped over
/// short reads, interrupts retried, any failure doubting, every
/// step spent from a per-open [`HashWorkBudget`]. The pin closes
/// after the agreement reads: they are proof input, so a move under
/// them refuses as torn instead of mixing the fetched tables with
/// another generation's hashes.
pub(crate) fn fetch_ranged_elf_with_agreement(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<(RangedElf, bool), String> {
    use std::cell::RefCell;
    let pin = RangedPin::open(file)?;
    let reader = RefCell::new(reader);
    let ranged = fetch_ranged_elf_inner(
        file,
        |file, bytes, offset| reader.borrow_mut()(file, bytes, offset),
        &pin,
    )?;
    let read_at = |offset: u64, len: usize| -> Option<Vec<u8>> {
        agreement_probe_at(file, offset, len, &reader)
    };
    let agree = ranged_dynamic_agreement(&ranged, &read_at, &mut HashWorkBudget::per_open());
    let _ = pin.check(file)?;
    Ok((ranged, agree))
}

/// One bracketed ranged export proof: the fetched ranges, the
/// export walk over them, whether the section and dynamic-segment
/// views agree, whether every found name resolves through a present
/// hash form, and the hash work the proof spent (bytes moved and
/// chain steps walked, for the caller's pass-budget charge).
#[derive(Debug)]
pub(crate) struct RangedProof {
    pub ranged: RangedElf,
    pub walk: crate::elf::ExportWalk,
    pub agree: bool,
    pub resolved: bool,
    pub hash_bytes: u64,
    pub hash_steps: u64,
    /// The shared account ran out mid-proof: the gap names the
    /// exhaustion, not a borrowed disagreement.
    pub hash_exhausted: bool,
}

/// Fetch plus the full export proof in one bracket: the ranges, the
/// export walk, the section/dynamic agreement, and the found-name
/// resolution. The walk is pure over the fetched bytes; the
/// agreement and resolution reads run through the same `reader`
/// before the pin closes, so every read the proof uses sits inside
/// the bracket. Both halves share one per-open [`HashWorkBudget`]:
/// resolution is skipped outright when agreement already failed, so
/// a doubted extent pays no second parse. With no names wanted the
/// walk is empty and resolution holds vacuously, exactly like the
/// inspection API.
pub(crate) fn fetch_ranged_elf_with_proof(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
) -> Result<RangedProof, String> {
    fetch_ranged_elf_with_proof_budget(file, reader, wanted, &mut HashWorkBudget::per_open())
}

/// [`fetch_ranged_elf_with_proof`] over a caller-owned account: a
/// fallback proof shares the per-open allowance (and its spend)
/// with the proof that declined before it, never a second full
/// budget. The returned spend is the account's cumulative total.
pub(crate) fn fetch_ranged_elf_with_proof_budget(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
    budget: &mut HashWorkBudget,
) -> Result<RangedProof, String> {
    use std::cell::RefCell;
    let pin = RangedPin::open(file)?;
    let reader = RefCell::new(reader);
    let ranged = fetch_ranged_elf_inner(
        file,
        |file, bytes, offset| reader.borrow_mut()(file, bytes, offset),
        &pin,
    )?;
    let walk = if wanted.is_empty() {
        crate::elf::ExportWalk::default()
    } else {
        ranged_export_walk(&ranged, wanted)
    };
    let read_at = |offset: u64, len: usize| -> Option<Vec<u8>> {
        agreement_probe_at(file, offset, len, &reader)
    };
    let agree = ranged_dynamic_agreement(&ranged, &read_at, budget);
    let names: Vec<&str> = walk.exports.iter().map(|(name, _)| name.as_str()).collect();
    // An empty find holds vacuously (no spend); otherwise a failed
    // agreement skips resolution outright — the extent doubt already
    // decides, so no second parse pays.
    let resolved = names.is_empty()
        || (agree && ranged_found_exports_resolve(&ranged, &read_at, &names, budget));
    let _ = pin.check(file)?;
    Ok(RangedProof {
        ranged,
        walk,
        agree,
        resolved,
        hash_bytes: budget.bytes_moved(),
        hash_steps: budget.steps_spent(),
        hash_exhausted: budget.exhausted(),
    })
}

/// One agreement hash read: the exact bounded request through the
/// shared capped loop, so a hostile reader fails the probe instead
/// of spinning the agreement. The size bound comes from the hash
/// validators' own caps (chain-symbol cap, section-end checks), not
/// from the probe: real bucket/chain arrays are hundreds of bytes,
/// and a clamped prefix would doubt valid providers. Short of the
/// request, or any error, doubts — never a silent prefix.
pub(crate) fn agreement_probe_at(
    file: &std::fs::File,
    offset: u64,
    len: usize,
    reader: &std::cell::RefCell<
        impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    >,
) -> Option<Vec<u8>> {
    let mut bytes = vec![0u8; len];
    let (done, error) = loop_read_capped_at(&mut bytes, offset, |slot, at| {
        reader.borrow_mut()(file, slot, at)
    });
    if error.is_some() || done < len {
        return None;
    }
    Some(bytes)
}
