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

#[cfg(test)]
pub(crate) mod request_fixture;
pub(crate) mod requests;

use crate::elf::{
    ElfAbi, ElfHeaderLayout, MAX_INTERPRETER_BYTES, elf_header_layout, section_table_range,
    section0_location, table_bounds_from_header,
};
use crate::elf_hash::{HashReads, ProofMeter};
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
/// ranges, in program order. Every translation goes through
/// [`loader_view`], the same view as the contiguous path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RangedLoad {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

impl RangedElf {
    /// The one loader view of this file: its loads and its
    /// `PT_DYNAMIC` count (see [`loader_view`]).
    pub(crate) fn loader_view(&self) -> crate::loader_view::LoaderView {
        loader_view(&self.loads, self.dynamic_count)
    }
}

/// The one loader view over ranged loads (see
/// [`crate::loader_view::LoaderView`]). The `PT_DYNAMIC` count is a
/// required argument, so no view of a ranged file can drop it: more
/// than one makes every translation doubt.
pub(crate) fn loader_view(
    loads: &[RangedLoad],
    dynamic_count: usize,
) -> crate::loader_view::LoaderView {
    crate::loader_view::LoaderView::new(
        loads
            .iter()
            .map(|load| crate::loader_view::LoadSegment {
                vaddr: load.vaddr,
                offset: load.offset,
                filesz: load.filesz,
                memsz: load.memsz,
                executable: load.flags & elf::PF_X != 0,
            })
            .collect(),
    )
    .dynamic_segments(dynamic_count)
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
    /// How many `PT_DYNAMIC` headers the file has; every view of it
    /// goes through [`RangedElf::loader_view`], which applies it.
    pub dynamic_count: usize,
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

/// Fetch the ranged proof: the header, program headers, section
/// table, dynamic array, symbol/string spans and interpreter, each
/// at its offset and each length-capped. A size/timestamp pin
/// brackets the fetch: anything that moved under it refuses as torn
/// instead of mixing generations. Short of a span with a matching
/// pin is corruption (bytes claimed past EOF), exactly as the
/// contiguous parse refuses out-of-range tables.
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
    if ehdr.len() < 64 {
        return Err("not an ELF object".into());
    }
    let class = requests::classify(&ehdr)?;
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

    let header = class.header(&ehdr, section0.as_deref())?;
    let phdr_bytes = header.bounds.program_table_bytes;
    let (phdrs, complete) = fetch_range(&mut read_at, header.phoff, phdr_bytes, phdr_bytes)?;
    if !complete {
        return Err("program table extends past end of file".into());
    }
    let programs = header.programs(&phdrs, pin.check(file)?)?;
    let sections = if let Some((offset, size)) = header.sections {
        let (table, complete) = fetch_range(&mut read_at, offset, size as u64, size as u64)?;
        if !complete {
            return Err("section table extends past end of file".into());
        }
        header.parse_table(&table)?
    } else {
        Vec::new()
    };
    let mut tables = requests::Tables::new(header, programs, sections);
    while let Some((part, span)) = tables.next()? {
        let (bytes, complete) = fetch_range(&mut read_at, span.offset, span.size, span.cap)?;
        if part == requests::Part::Interpreter && !complete {
            let _ = pin.check(file)?;
            return Err("malformed PT_INTERP file range".into());
        }
        tables.push(span, bytes);
    }
    let _ = pin.check(file)?;
    tables.finish()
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

/// One bracketed ranged export proof: the fetched ranges, the
/// export walk over them, whether the section and dynamic-segment
/// views agree, and whether every found name resolves through a
/// present hash form. The hash work rides the open's
/// [`ProofMeter`], never this record: a refusal after the reads
/// (a torn pin, a failed fetch) keeps the spend on the meter.
#[derive(Debug)]
pub(crate) struct RangedProof {
    pub ranged: RangedElf,
    pub walk: crate::elf::ExportWalk,
    pub agree: bool,
    pub resolved: bool,
}

/// Fetch plus the full export proof in one bracket: the ranges, the
/// export walk, the section/dynamic agreement, and the found-name
/// resolution. The walk is pure over the fetched bytes; the
/// agreement and resolution reads run through the same `reader` at
/// their exact bounded sizes (headers, bucket/chain arrays, 4 KiB
/// chain chunks), looped over short reads, interrupts retried, any
/// failure doubting, before the pin closes, so every read the proof
/// uses sits inside the bracket. Both halves spend from the open's
/// one [`ProofMeter`] (a fallback that declined into here keeps
/// spending the same account): resolution is skipped outright when
/// agreement already failed, so a doubted extent pays no second
/// parse. With no names wanted the walk is empty and resolution
/// holds vacuously, exactly like the inspection API.
pub(crate) fn fetch_ranged_elf_with_proof(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
    meter: &mut ProofMeter,
) -> Result<RangedProof, String> {
    use std::cell::RefCell;
    let pin = RangedPin::open(file)?;
    let reader = RefCell::new(reader);
    let ranged = fetch_ranged_elf_inner(
        file,
        |file, bytes, offset| reader.borrow_mut()(file, bytes, offset),
        &pin,
    )?;
    let probe = |offset: u64, len: usize| -> Option<Vec<u8>> {
        agreement_probe_at(file, offset, len, &reader)
    };
    let proof = prove_tables(ranged, wanted, &probe, meter);
    let _ = pin.check(file)?;
    Ok(proof)
}

pub(crate) fn prove_tables(
    ranged: RangedElf,
    wanted: &[&str],
    probe: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    meter: &mut ProofMeter,
) -> RangedProof {
    let walk = if wanted.is_empty() {
        crate::elf::ExportWalk::default()
    } else {
        ranged_export_walk(&ranged, wanted)
    };
    let mut src = HashReads::probed(probe, meter);
    let agree = ranged_dynamic_agreement(&ranged, &mut src);
    let names: Vec<&str> = walk.exports.iter().map(|(name, _)| name.as_str()).collect();
    // An empty find holds vacuously (no spend); otherwise a failed
    // agreement skips resolution outright — the extent doubt already
    // decides, so no second parse pays.
    let resolved =
        names.is_empty() || (agree && ranged_found_exports_resolve(&ranged, &names, &mut src));
    RangedProof {
        ranged,
        walk,
        agree,
        resolved,
    }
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
