//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural classification (ELF magic, endianness, class/machine),
//! segment-range validation, and address translation, served by the
//! re-extracted owner (`owner::elf_snapshot`, `owner::loader_view`).
//! The validated handle ([`ValidatedObject`]) is the one entry every
//! export walk goes through, so corrupt headers refuse before any
//! address translation.

use object::Object as _;

use crate::ElfError;
use crate::owner::elf_snapshot as owner;

pub use crate::owner::elf::{ElfAbi, SymbolFact};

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

/// The classification gate over bytes already in memory (owner
/// `classified_object`): the table gate, the conventional-ELF check and
/// the parse, without segment validation (a retained prefix cannot
/// prove its segments).
pub fn classified_object(data: &[u8]) -> Result<(object::File<'_>, ElfAbi), ElfError> {
    owner::classified_object(data).map_err(ElfError::from_owner)
}

/// The plain parse after the gate (owner `parse`).
pub(crate) fn parse(data: &[u8]) -> Result<object::File<'_>, ElfError> {
    owner::parse(data).map_err(ElfError::from_owner)
}

/// Classification plus segment validation (owner
/// `classified_validated_object`).
#[allow(clippy::type_complexity)]
pub(crate) fn classified_validated_object(
    data: &[u8],
) -> Result<(object::File<'_>, ElfAbi, Vec<(u64, u64)>), ElfError> {
    owner::classified_validated_object(data).map_err(ElfError::from_owner)
}

/// One validated parse of an ELF's bytes: classification, table gate
/// and segment validation applied once, then every inspection query
/// served from the same parse.
#[derive(Debug)]
pub struct ValidatedObject<'a> {
    object: object::File<'a>,
    abi: ElfAbi,
    executable_ranges: Vec<(u64, u64)>,
}

impl<'a> ValidatedObject<'a> {
    /// Classify and validate `data`; refuses exactly as the owner's
    /// `classified_validated_object`.
    pub fn parse(data: &'a [u8]) -> Result<Self, ElfError> {
        let (object, abi, executable_ranges) = classified_validated_object(data)?;
        Ok(Self {
            object,
            abi,
            executable_ranges,
        })
    }

    /// The object's ABI.
    pub fn abi(&self) -> ElfAbi {
        self.abi
    }

    /// Executable `[start, end)` file ranges.
    pub fn executable_ranges(&self) -> &[(u64, u64)] {
        &self.executable_ranges
    }

    /// The owner's dynamic-symbol export walk for `wanted`, plus the
    /// presence bit for the caller-chosen `presence` names (any symbol
    /// type, any `wanted`; the owner's `getter_present` is this bit for
    /// `["C_GetInterface", "C_GetInterfaceList"]`).
    pub fn export_walk(&self, wanted: &[&str], presence: &[&str]) -> crate::ExportWalk {
        crate::exports::export_walk(&self.object, wanted, presence)
    }

    /// Function starts proven from symbols and `.eh_frame_hdr` (owner
    /// `function_starts_in_object`); a flood past the bound refuses.
    pub fn function_starts(&self) -> Result<Vec<u64>, ElfError> {
        crate::owner::elf_exports::function_starts_in_object(&self.object)
            .map_err(ElfError::from_owner)
    }

    /// DT_NEEDED names in dynamic order (owner
    /// `needed_libraries_in_object`).
    pub fn needed_libraries(&self) -> Result<Vec<String>, ElfError> {
        crate::owner::elf_needed::needed_libraries_in_object(&self.object)
            .map_err(ElfError::from_owner)
    }

    /// The GNU build-id note, if any.
    pub fn build_id(&self) -> Result<Option<Vec<u8>>, ElfError> {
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
        assert!(!validated.function_starts().unwrap().is_empty());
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
        // v0.8.1: the IFUNC export counts (its offset names the
        // resolver), but it is never a definition export.
        assert_eq!(walk.exports.len(), 1, "ifunc exports count");
        assert!(
            walk.definition_exports.is_empty(),
            "ifunc is not a definition"
        );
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
        let before = ValidatedObject::parse(&bytes)
            .unwrap()
            .function_starts()
            .unwrap();
        assert!(!before.is_empty());
        let after = ValidatedObject::parse(&patched)
            .unwrap()
            .function_starts()
            .unwrap();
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
