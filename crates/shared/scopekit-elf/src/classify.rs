//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural classification (ELF magic, endianness, class/machine),
//! segment-range validation, and address translation. The validated
//! handle ([`ValidatedObject`]) is the one entry every export walk goes
//! through, so corrupt headers refuse before any address translation.

use object::read::elf::ProgramHeader as _;
use object::{Architecture, BinaryFormat, Object as _, ObjectSegment as _};

use crate::ElfError;
use crate::bounds::{
    ElfTableBounds, dyn_span_sizes, elf_header_layout, section_table_range, section0_location,
    table_bounds_from_header,
};

pub(crate) const MAX_INTERPRETER_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SymbolFact {
    pub virtual_address: u64,
    pub file_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ElfAbi {
    Lp64,
    Ilp32,
}

/// Whether an opened file plausibly starts a conventional x86 ELF:
/// magic, 32/64-bit class, little-endian, i386/x86-64 machine — the
/// structural gate without the table walk, read from the first 20
/// bytes. Short or failed reads are not ELF.
pub fn is_conventional_elf(file: &std::fs::File) -> bool {
    use std::os::unix::fs::FileExt as _;
    let mut header = [0u8; 20];
    if file.read_at(&mut header, 0).unwrap_or(0) != 20 {
        return false;
    }
    let class = header[4];
    let machine = u16::from_le_bytes([header[18], header[19]]);
    header.starts_with(b"\x7fELF")
        && (class == 1 || class == 2)
        && header[5] == 1
        && (machine == 3 || machine == 62)
}

/// Table bounds for bytes already in memory (mappings, snapshots):
/// the ELF header prefix plus section 0 sliced from the same bytes,
/// plus the already-bounded section table for the dynamic spans.
/// Refuses over-cap header tables with their named gap refusals and
/// non-ELF, unknown-class, and big-endian files with the legacy texts
/// before any parse; spans are only sized, never refused here, so
/// snapshots, pins and run's launch classification admit real spans.
/// Anything else unreadable admits for the parser's fast failure.
pub(crate) fn gate_table_bounds(data: &[u8]) -> Result<ElfTableBounds, ElfError> {
    let header = data.get(..64).unwrap_or(data);
    let section0 = section0_location(header).and_then(|(offset, size)| {
        usize::try_from(offset)
            .ok()
            .and_then(|offset| data.get(offset..offset.checked_add(size)?))
    });
    let mut bounds = table_bounds_from_header(header, section0)?;
    let Some((offset, bytes)) = section_table_range(header, &bounds) else {
        return Ok(bounds);
    };
    let class = header.get(4).copied().unwrap_or(0);
    let Some(layout) = elf_header_layout(class) else {
        return Ok(bounds);
    };
    let Ok(offset) = usize::try_from(offset) else {
        return Ok(bounds);
    };
    let Some(end) = offset.checked_add(bytes) else {
        return Ok(bounds);
    };
    let Some(table) = data.get(offset..end) else {
        return Ok(bounds);
    };
    let file_len = data.len() as u64;
    let (dynsym, dynstr, dynamic) = dyn_span_sizes(table, layout, bounds.section_entries, file_len);
    bounds.dynsym_bytes = dynsym;
    bounds.dynstr_bytes = dynstr;
    bounds.dynamic_bytes = dynamic;
    Ok(bounds)
}

/// Structural classification only (ELF magic, endianness, class/machine);
/// segment ranges are unchecked. Never translate addresses or offsets from
/// the returned object — use [`classified_validated_object`] for any export
/// walk or range query. The table gate runs first, so every entry point
/// funnelling here refuses over-cap header tables and non-ELF,
/// unknown-class, and big-endian files before the parser walks them;
/// dynamic spans are only sized here, never refused. The checks below
/// are defense in depth for what the gate admits.
pub(crate) fn classified_object(data: &[u8]) -> Result<(object::File<'_>, ElfAbi), ElfError> {
    gate_table_bounds(data)?;
    let object = object::File::parse(data).map_err(|error| ElfError::Unparseable {
        detail: error.to_string(),
    })?;
    if object.format() != BinaryFormat::Elf {
        return Err(ElfError::NotElf {
            format: format!("{:?}", object.format()),
        });
    }
    if !object.is_little_endian() {
        return Err(ElfError::NotLittleEndian);
    }
    let abi = match (object.is_64(), object.architecture()) {
        (true, Architecture::X86_64) => ElfAbi::Lp64,
        (false, Architecture::I386) => ElfAbi::Ilp32,
        _ => {
            return Err(ElfError::Unconventional {
                is_64: object.is_64(),
                architecture: format!("{:?}", object.architecture()),
            });
        }
    };
    Ok((object, abi))
}

pub(crate) fn parse(data: &[u8]) -> Result<object::File<'_>, ElfError> {
    classified_object(data).map(|(object, _)| object)
}

/// Segment-range validation shared by the snapshot and demand-paged paths:
/// every segment's virtual range must not overflow `u64`, and every file
/// range must lie within the `data_len` bytes actually present. Returns the
/// executable file ranges for the attachability index. Both
/// query paths refuse corrupt headers here, before any address translation.
pub(crate) fn validated_segment_ranges(
    object: &object::File<'_>,
    data_len: u64,
) -> Result<Vec<(u64, u64)>, ElfError> {
    let mut executable_ranges = Vec::new();
    for segment in object.segments() {
        segment
            .address()
            .checked_add(segment.size())
            .ok_or(ElfError::SegmentVaddrOverflow)?;
        let file_range = {
            let (start, size) = segment.file_range();
            let end = start
                .checked_add(size)
                .ok_or(ElfError::SegmentFileRangeOverflow)?;
            if end > data_len {
                return Err(ElfError::SegmentPastEnd);
            }
            (start, end)
        };
        if segment.permissions().executable() {
            executable_ranges.push(file_range);
        }
    }
    Ok(executable_ranges)
}

/// `classified_object` plus the snapshot's segment-range validation, with
/// the executable file ranges the parse produced. Every export walk goes
/// through here so corrupt headers refuse before any address translation.
/// The snapshot constructor keeps its own order (interpreter first) and does
/// not use this entry, preserving its error precedence for doubly-corrupt
/// images.
// The tuple return matches the file's existing export-facts tuples; no alias
// without a new shared type.
#[allow(clippy::type_complexity)]
pub(crate) fn classified_validated_object(
    data: &[u8],
) -> Result<(object::File<'_>, ElfAbi, Vec<(u64, u64)>), ElfError> {
    let (object, abi) = classified_object(data)?;
    let executable_ranges = validated_segment_ranges(&object, data.len() as u64)?;
    Ok((object, abi, executable_ranges))
}

pub(crate) fn file_offset(object: &object::File<'_>, address: u64) -> Option<u64> {
    translate_file_offset(object, address, false)
}

/// `file_offset` restricted to executable segments: a function-entry
/// proof must resolve through a `PF_X` segment, so an address in a
/// data segment (a decoy symbol, a corrupt unwind entry) translates
/// to no file offset and contributes no proof. Data lookups keep the
/// unrestricted `file_offset` above.
pub(crate) fn executable_file_offset(object: &object::File<'_>, address: u64) -> Option<u64> {
    translate_file_offset(object, address, true)
}

fn translate_file_offset(
    object: &object::File<'_>,
    address: u64,
    executable_only: bool,
) -> Option<u64> {
    object.segments().find_map(|segment| {
        if executable_only && !segment.permissions().executable() {
            return None;
        }
        let start = segment.address();
        let end = start.checked_add(segment.size())?;
        if !(start..end).contains(&address) {
            return None;
        }
        let (file_start, file_size) = segment.file_range();
        let delta = address - start;
        (delta < file_size)
            .then(|| file_start.checked_add(delta))
            .flatten()
    })
}

pub(crate) fn load_memory_contains(object: &object::File<'_>, address: u64, end: u64) -> bool {
    macro_rules! contains {
        ($elf:expr) => {{
            let endian = $elf.endian();
            $elf.elf_program_headers()
                .iter()
                .filter(|segment| segment.p_type(endian) == object::elf::PT_LOAD)
                .any(|segment| {
                    let start: u64 = segment.p_vaddr(endian).into();
                    let size: u64 = segment.p_memsz(endian).into();
                    start <= address
                        && start
                            .checked_add(size)
                            .is_some_and(|segment_end| end <= segment_end)
                })
        }};
    }
    match object {
        object::File::Elf32(object) => contains!(object),
        object::File::Elf64(object) => contains!(object),
        _ => false,
    }
}

pub(crate) fn interpreter(
    object: &object::File<'_>,
) -> Result<Option<std::ops::Range<usize>>, ElfError> {
    let mut found = None;
    macro_rules! read_interpreter {
        ($elf:expr) => {{
            for segment in $elf
                .elf_program_headers()
                .iter()
                .filter(|segment| segment.p_type($elf.endian()) == object::elf::PT_INTERP)
            {
                if found.is_some() {
                    return Err(ElfError::MultipleInterp);
                }
                let bytes = segment
                    .data($elf.endian(), $elf.data())
                    .map_err(|_| ElfError::MalformedInterpRange)?;
                if bytes.is_empty() || bytes.len() > MAX_INTERPRETER_BYTES {
                    return Err(ElfError::InterpLength { len: bytes.len() });
                }
                let Some(path) = bytes.strip_suffix(&[0]) else {
                    return Err(ElfError::InterpUnterminated);
                };
                if path.is_empty() || path.contains(&0) {
                    return Err(ElfError::InterpEmptyOrEmbeddedNul);
                }
                let (offset, _) = segment.file_range($elf.endian());
                let start: usize = offset
                    .try_into()
                    .map_err(|_| ElfError::InterpOffsetTooBig)?;
                let end = start
                    .checked_add(path.len())
                    .ok_or(ElfError::InterpRangeOverflow)?;
                found = Some(start..end);
            }
        }};
    }
    match object {
        object::File::Elf32(object) => read_interpreter!(object),
        object::File::Elf64(object) => read_interpreter!(object),
        _ => return Err(ElfError::NotElfBare),
    }
    Ok(found)
}

/// One classified and segment-validated ELF over borrowed bytes: the
/// single parse behind the identity inspection's build-id read, export
/// walk, function-start proof and needed-library list. Every query
/// refuses corrupt headers before any address translation.
#[derive(Debug)]
pub struct ValidatedObject<'a> {
    object: object::File<'a>,
    abi: ElfAbi,
    executable_ranges: Vec<(u64, u64)>,
}

impl<'a> ValidatedObject<'a> {
    /// Classify and segment-validate `data`, keeping the executable file
    /// ranges the parse produced.
    pub fn parse(data: &'a [u8]) -> Result<Self, ElfError> {
        let (object, abi, executable_ranges) = classified_validated_object(data)?;
        Ok(Self {
            object,
            abi,
            executable_ranges,
        })
    }

    /// The classified ABI (64-bit x86-64 or 32-bit i386).
    pub fn abi(&self) -> ElfAbi {
        self.abi
    }

    /// The validated executable file ranges, for the attachability index.
    pub fn executable_ranges(&self) -> &[(u64, u64)] {
        &self.executable_ranges
    }

    /// The shared exports walk over these bytes (see
    /// [`crate::ExportWalk`]). `presence` names caller-chosen symbols
    /// whose mere presence is reported.
    pub fn export_walk(&self, wanted: &[&str], presence: &[&str]) -> crate::ExportWalk {
        crate::exports::exports_matching_in_object(&self.object, wanted, presence)
    }

    /// File offsets of proven function entries (see
    /// `function_starts_in_object`): every `STT_FUNC` definition plus
    /// every `.eh_frame_hdr` FDE start through executable segments only.
    /// Sorted, deduplicated.
    pub fn function_starts(&self) -> Vec<u64> {
        crate::exports::function_starts_in_object(&self.object)
    }

    /// `DT_NEEDED` library names in dynamic-section order.
    pub fn needed_libraries(&self) -> Result<Vec<String>, ElfError> {
        crate::exports::needed_libraries_in_object(&self.object)
    }

    /// The GNU build-id (`NT_GNU_BUILD_ID` note, read from notes and
    /// program headers alike), or `None` when the object carries none.
    pub fn build_id(&self) -> Result<Option<Vec<u8>>, ElfError> {
        use object::Object as _;
        self.object
            .build_id()
            .map(|id| id.map(<[u8]>::to_vec))
            .map_err(|error| ElfError::BuildIdRead {
                detail: error.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    fn open(bytes: &[u8]) -> (std::fs::File, std::path::PathBuf) {
        let dir = fixture::unique_dir("classify");
        let path = fixture::write_file(&dir, "case", bytes);
        (std::fs::File::open(&path).unwrap(), dir)
    }

    #[test]
    fn launch_sniff_checks_magic_class_endianness_machine() {
        let mut good = vec![0u8; 64];
        good[0..4].copy_from_slice(b"\x7fELF");
        good[4] = 2;
        good[5] = 1;
        good[18] = 62;
        let (file, _dir) = open(&good);
        assert!(is_conventional_elf(&file));
        good[4] = 1;
        good[18] = 3;
        good[19] = 0;
        let (file, _dir) = open(&good);
        assert!(is_conventional_elf(&file));
        // Class/machine mismatch still passes: the gates are independent.
        good[4] = 1;
        good[18] = 62;
        let (file, _dir) = open(&good);
        assert!(is_conventional_elf(&file));
        for (case, patch) in [
            ("bad-magic", (0u8, 0u8)),
            ("bad-class", (4, 3)),
            ("big-endian", (5, 2)),
            ("bad-machine", (18, 40)),
        ] {
            let mut bad = good.clone();
            bad[4] = 2;
            bad[18] = 62;
            bad[patch.0 as usize] = patch.1;
            let (file, _dir) = open(&bad);
            assert!(!is_conventional_elf(&file), "{case}");
        }
        // Short reads are not ELF.
        let (file, _dir) = open(&good[..19]);
        assert!(!is_conventional_elf(&file));
        let (file, _dir) = open(b"");
        assert!(!is_conventional_elf(&file));
    }

    #[test]
    fn validated_object_parses_both_abis_and_refuses_the_rest() {
        let dir = fixture::unique_dir("classify-abi");
        let provider = std::fs::read(fixture::gcc_provider(&dir, "provider")).unwrap();
        let validated = ValidatedObject::parse(&provider).unwrap();
        assert_eq!(validated.abi(), ElfAbi::Lp64);
        assert!(!validated.executable_ranges().is_empty());
        let provider32 = std::fs::read(fixture::gcc32_provider(&dir, "provider32")).unwrap();
        assert_eq!(
            ValidatedObject::parse(&provider32).unwrap().abi(),
            ElfAbi::Ilp32
        );
        // Class/machine mismatch: 64-bit header, i386 machine.
        let mut mismatch = provider.clone();
        fixture::put_u16(&mut mismatch, 18, 3);
        let error = ValidatedObject::parse(&mismatch).unwrap_err();
        assert!(matches!(error, ElfError::Unconventional { .. }));
        assert!(error.reason().contains("class 64"));
        // Foreign machine.
        let mut arm = provider.clone();
        fixture::put_u16(&mut arm, 18, 183); // EM_AARCH64
        assert!(matches!(
            ValidatedObject::parse(&arm).unwrap_err(),
            ElfError::Unconventional { .. }
        ));
        // Non-ELF.
        assert!(matches!(
            ValidatedObject::parse(b"#!/bin/sh\n").unwrap_err(),
            ElfError::Unparseable { .. }
        ));
    }

    #[test]
    fn validated_object_serves_the_inspection_queries() {
        let dir = fixture::unique_dir("classify-inspect");
        let provider = std::fs::read(fixture::gcc_getter_provider(&dir, "getters")).unwrap();
        let validated = ValidatedObject::parse(&provider).unwrap();
        // Exports in dynsym order with file offsets.
        let walk = validated.export_walk(&["C_GetFunctionList"], &["C_GetInterface"]);
        assert_eq!(walk.exports.len(), 1);
        assert_eq!(walk.exports[0].0, "C_GetFunctionList");
        assert!(walk.presence_present, "the getter is defined too");
        assert!(!walk.witness_fault);
        // A narrow wanted list cannot hide the presence bit.
        let walk = validated.export_walk(&[], &["C_GetInterfaceList"]);
        assert!(walk.exports.is_empty());
        assert!(walk.presence_present);
        // Needed libraries in dynamic order; build-id present.
        let libc = std::fs::read(fixture::gcc_libc_provider(&dir, "libcuser")).unwrap();
        let needed = ValidatedObject::parse(&libc)
            .unwrap()
            .needed_libraries()
            .unwrap();
        assert_eq!(needed, vec!["libc.so.6".to_string()]);
        let build_id = validated.build_id().unwrap();
        assert!(build_id.is_some(), "gcc links a GNU build-id by default");
        assert!(!validated.function_starts().is_empty());
    }

    #[test]
    fn function_starts_require_text_kind() {
        let dir = fixture::unique_dir("classify-kind");
        let bytes = std::fs::read(fixture::gcc_provider(&dir, "provider")).unwrap();
        // Retype the hook as data and slide it one byte into the
        // function body (no entry there, so no unwind proof either):
        // the starts set must not gain the slid offset.
        let mut patched = bytes.clone();
        let index = fixture::dynsym_index_of(&patched, "C_GetFunctionList").unwrap();
        let at = fixture::dynsym_at(&patched, index);
        patched[at + 4] = (patched[at + 4] & 0xf0) | 1; // STT_OBJECT
        let addr = fixture::get_u64(&patched, at + 8);
        fixture::put_u64(&mut patched, at + 8, addr + 1);
        let before = ValidatedObject::parse(&bytes).unwrap().function_starts();
        let after = ValidatedObject::parse(&patched).unwrap().function_starts();
        assert_eq!(before, after, "a data symbol adds no function start");
    }

    #[test]
    fn presence_bit_ignores_symbol_type_and_wanted() {
        let dir = fixture::unique_dir("classify-ifunc");
        let bytes = std::fs::read(fixture::gcc_getter_provider(&dir, "getters")).unwrap();
        // Retype the C_GetInterface definition as STT_GNU_IFUNC (bind
        // preserved) in both symbol tables: still a presence hit, never
        // an export.
        let mut patched = bytes.clone();
        let index = fixture::dynsym_index_of(&patched, "C_GetInterface").unwrap();
        let at = fixture::dynsym_at(&patched, index);
        patched[at + 4] = (patched[at + 4] & 0xf0) | 10; // STT_GNU_IFUNC
        let index = fixture::symtab_index_of(&patched, "C_GetInterface").unwrap();
        let at = fixture::symtab_at(&patched, index);
        patched[at + 4] = (patched[at + 4] & 0xf0) | 10;
        let validated = ValidatedObject::parse(&patched).unwrap();
        // The presence bit follows `presence`, never `wanted`: divergent
        // lists prove the two parameters are not swapped.
        let walk = validated.export_walk(&["C_NotThere"], &["C_GetInterface"]);
        assert!(walk.exports.is_empty());
        assert!(walk.presence_present, "ifunc presence ignores wanted");
        let walk = validated.export_walk(&[], &["C_GetInterfaceList"]);
        assert!(walk.exports.is_empty());
        assert!(walk.presence_present);
        let walk = validated.export_walk(&["C_GetInterface"], &[]);
        assert!(walk.exports.is_empty(), "ifunc is not a definition");
        assert!(!walk.presence_present, "empty presence reports nothing");
        let snapshot = crate::ElfSnapshot::from_vec(patched).unwrap();
        assert_eq!(
            snapshot.defined_symbol("C_GetInterface").unwrap(),
            None,
            "ifunc is not a definition for direct lookup either"
        );
        assert_eq!(
            snapshot
                .defined_symbol_virtual_address("C_GetInterface", 8)
                .unwrap(),
            None,
            "ifunc is not a definition for address lookup either"
        );
    }

    /// First `PT_LOAD` with(out) the execute flag:
    /// `(vaddr, filesz, memsz)`.
    fn load_segment(bytes: &[u8], executable: bool) -> (u64, u64, u64) {
        let phoff = fixture::get_u64(bytes, 0x20) as usize;
        let phnum = fixture::get_u16(bytes, 0x38) as usize;
        for index in 0..phnum {
            let at = phoff + index * 56;
            let tag = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            if tag != 1 {
                continue;
            }
            let flags = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
            if (flags & 1 != 0) == executable {
                return (
                    fixture::get_u64(bytes, at + 16),
                    fixture::get_u64(bytes, at + 32),
                    fixture::get_u64(bytes, at + 40),
                );
            }
        }
        panic!("no matching load segment");
    }

    /// First `PT_LOAD` with a zero-filled tail: `(vaddr, filesz, memsz)`.
    fn bss_segment(bytes: &[u8]) -> (u64, u64, u64) {
        let phoff = fixture::get_u64(bytes, 0x20) as usize;
        let phnum = fixture::get_u16(bytes, 0x38) as usize;
        for index in 0..phnum {
            let at = phoff + index * 56;
            if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 1 {
                continue;
            }
            let vaddr = fixture::get_u64(bytes, at + 16);
            let filesz = fixture::get_u64(bytes, at + 32);
            let memsz = fixture::get_u64(bytes, at + 40);
            if filesz < memsz {
                return (vaddr, filesz, memsz);
            }
        }
        panic!("no load with a zero-filled tail");
    }

    #[test]
    fn function_starts_exclude_data_segment_symbols() {
        let dir = fixture::unique_dir("classify-data");
        let bytes = std::fs::read(fixture::gcc_provider(&dir, "provider")).unwrap();
        // Move the hook definition into a data segment: it must
        // contribute no function start.
        let (data_vaddr, _, _) = load_segment(&bytes, false);
        let mut patched = bytes.clone();
        let index = fixture::dynsym_index_of(&patched, "C_GetFunctionList").unwrap();
        let at = fixture::dynsym_at(&patched, index);
        fixture::put_u64(&mut patched, at + 8, data_vaddr + 8);
        let before = ValidatedObject::parse(&bytes).unwrap().function_starts();
        assert!(!before.is_empty());
        let after = ValidatedObject::parse(&patched).unwrap().function_starts();
        // The data address translates through its load to some file
        // offset; whatever it is, it proves no function entry.
        for offset in &after {
            assert!(
                before.contains(offset),
                "a data symbol added function start {offset:#x}"
            );
        }
    }

    #[test]
    fn defined_symbol_skips_segment_end_addresses() {
        let dir = fixture::unique_dir("classify-end");
        let bytes = std::fs::read(fixture::gcc_provider(&dir, "provider")).unwrap();
        let expected = crate::ElfSnapshot::from_vec(bytes.clone())
            .unwrap()
            .defined_symbol("C_GetFunctionList")
            .unwrap();
        // The first byte past the file-backed end of a load with a
        // zero-filled tail: contained in memory, untranslatable to a
        // file offset. The dynamic entry is skipped, so the
        // static-table fact stands.
        let (vaddr, filesz, memsz) = bss_segment(&bytes);
        assert!(filesz < memsz);
        let mut patched = bytes.clone();
        let index = fixture::dynsym_index_of(&patched, "C_GetFunctionList").unwrap();
        let at = fixture::dynsym_at(&patched, index);
        fixture::put_u64(&mut patched, at + 8, vaddr + filesz);
        let snapshot = crate::ElfSnapshot::from_vec(patched).unwrap();
        assert_eq!(
            snapshot.defined_symbol("C_GetFunctionList").unwrap(),
            expected
        );
    }

    #[test]
    fn witness_fault_marks_skipped_symbols() {
        let dir = fixture::unique_dir("classify-fault");
        let bytes = std::fs::read(fixture::gcc_provider(&dir, "provider")).unwrap();
        // An unreadable name (st_name past the string table).
        let mut patched = bytes.clone();
        let index = fixture::dynsym_index_of(&patched, "C_GetFunctionList").unwrap();
        let at = fixture::dynsym_at(&patched, index);
        fixture::put_u32(&mut patched, at, u32::MAX);
        let validated = ValidatedObject::parse(&patched).unwrap();
        let walk = validated.export_walk(&["C_GetFunctionList"], &[]);
        assert!(walk.witness_fault, "the walk skipped an unreadable name");
        // A wanted definition outside every segment.
        let mut patched = bytes.clone();
        let index = fixture::dynsym_index_of(&patched, "C_GetFunctionList").unwrap();
        let at = fixture::dynsym_at(&patched, index);
        fixture::put_u64(&mut patched, at + 8, 0x0bad_f00d_0000);
        let validated = ValidatedObject::parse(&patched).unwrap();
        let walk = validated.export_walk(&["C_GetFunctionList"], &[]);
        assert!(walk.exports.is_empty());
        assert!(walk.witness_fault);
    }
}
