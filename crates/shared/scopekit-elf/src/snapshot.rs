//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One bounded read of an already-opened ELF, retained for every later
//! query. Whole-file reads stay with the byte owner (the callers read
//! through `scopekit-heldfile` at the switch-over); the snapshot parses
//! bytes it already holds.

use std::ops::Range;

use object::Object as _;
use object::ObjectSymbol as _;

use crate::ElfError;
use crate::bounds::ElfTableBounds;
use crate::classify::{
    ElfAbi, SymbolFact, classified_object, file_offset, gate_table_bounds, interpreter,
    load_memory_contains, parse, validated_segment_ranges,
};
use crate::exports::{RawScanElfFacts, exports_matching_in_object, raw_scan_facts_from_bytes};

/// One bounded read of an already-opened ELF, retained for every later query.
#[derive(Debug)]
pub struct ElfSnapshot {
    data: Vec<u8>,
    abi: ElfAbi,
    interpreter: Option<Range<usize>>,
    executable_ranges: Vec<(u64, u64)>,
    table_bounds: ElfTableBounds,
}

impl ElfSnapshot {
    /// Parse already-read object bytes. The caller owns the read (and its
    /// budget); the snapshot keeps the bytes for every later query.
    pub fn from_vec(data: Vec<u8>) -> Result<Self, ElfError> {
        // The bounds are kept for pre-parse charging; `classified_object`
        // below re-runs the same header-only gate before parsing.
        let table_bounds = gate_table_bounds(&data)?;
        let (object, abi) = classified_object(&data)?;
        let interpreter = interpreter(&object)?;
        let executable_ranges = validated_segment_ranges(&object, data.len() as u64)?;

        Ok(Self {
            data,
            abi,
            interpreter,
            executable_ranges,
            table_bounds,
        })
    }

    pub fn abi(&self) -> ElfAbi {
        self.abi
    }

    /// The header-table bounds this snapshot was admitted under, for
    /// pre-parse charging by callers that read the bytes first.
    pub fn table_bounds(&self) -> ElfTableBounds {
        self.table_bounds
    }

    pub fn interpreter(&self) -> Option<&[u8]> {
        self.interpreter
            .as_ref()
            .map(|range| &self.data[range.clone()])
    }

    pub fn defined_symbol(&self, name: &str) -> Result<Option<SymbolFact>, ElfError> {
        let object = parse(&self.data)?;
        let mut found = None;
        for symbol in object.dynamic_symbols().chain(object.symbols()) {
            if symbol.name() != Ok(name) || !symbol.is_definition() {
                continue;
            }
            let Some(file_offset) = file_offset(&object, symbol.address()) else {
                continue;
            };
            let fact = SymbolFact {
                virtual_address: symbol.address(),
                file_offset,
            };
            match found {
                None => found = Some(fact),
                Some(previous) if previous == fact => {}
                Some(_) => {
                    return Err(ElfError::DuplicateSymbol {
                        name: name.to_string(),
                    });
                }
            }
        }
        Ok(found)
    }

    /// Address of one definition whose complete value lies in PT_LOAD memory.
    /// Unlike `defined_symbol`, this intentionally accepts zero-filled BSS.
    pub fn defined_symbol_virtual_address(
        &self,
        name: &str,
        size: usize,
    ) -> Result<Option<u64>, ElfError> {
        let object = parse(&self.data)?;
        let size = u64::try_from(size).map_err(|_| ElfError::SymbolSizeTooBig)?;
        let mut found = None;
        for symbol in object.dynamic_symbols().chain(object.symbols()) {
            if symbol.name() != Ok(name) || !symbol.is_definition() {
                continue;
            }
            let address = symbol.address();
            let end = address
                .checked_add(size)
                .ok_or_else(|| ElfError::SymbolRangeOverflow {
                    name: name.to_string(),
                })?;
            if !load_memory_contains(&object, address, end) {
                continue;
            }
            match found {
                None => found = Some(address),
                Some(previous) if previous == address => {}
                Some(_) => {
                    return Err(ElfError::DuplicateSymbol {
                        name: name.to_string(),
                    });
                }
            }
        }
        Ok(found)
    }

    pub fn is_executable_offset(&self, offset: u64) -> bool {
        self.executable_ranges
            .iter()
            .any(|(start, end)| *start <= offset && offset < *end)
    }

    /// File offset of the ELF entry point, or `Ok(None)` when no loaded
    /// segment covers it.
    pub fn entry_file_offset(&self) -> Result<Option<u64>, ElfError> {
        let object = parse(&self.data)?;
        Ok(file_offset(&object, object.entry()))
    }

    pub fn exports_matching(&self, wanted: &[&str]) -> Result<Vec<(String, u64)>, ElfError> {
        // The bytes were validated at construction, so the shared validation
        // always passes here; the walk still goes through the one entry.
        let (object, _, _) = crate::classify::classified_validated_object(&self.data)?;
        Ok(exports_matching_in_object(&object, wanted, &[]).exports)
    }

    /// Raw-scan facts over the retained bytes. `presence` names
    /// caller-chosen symbols whose mere presence is reported (see
    /// [`RawScanElfFacts::presence_present`]).
    pub fn raw_scan_facts(
        &self,
        wanted: &[&str],
        presence: &[&str],
    ) -> Result<RawScanElfFacts, ElfError> {
        raw_scan_facts_from_bytes(&self.data, wanted, presence)
    }

    /// The dynamic loader's `r_state` address: the `_r_debug` definition's
    /// virtual address plus the ABI's `r_debug` state offset (24 on Lp64,
    /// 12 on Ilp32), proven only when the whole `_r_debug` value lies in
    /// PT_LOAD memory. `Ok(None)` when the loader defines no `_r_debug`.
    pub fn loader_state_address(&self) -> Result<Option<u64>, ElfError> {
        let offset = match self.abi() {
            ElfAbi::Lp64 => 24,
            ElfAbi::Ilp32 => 12,
        };
        self.defined_symbol_virtual_address("_r_debug", offset + 4)?
            .map(|address| {
                address
                    .checked_add(offset as u64)
                    .ok_or(ElfError::LoaderStateOverflow)
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    fn provider() -> (Vec<u8>, std::path::PathBuf) {
        let dir = fixture::unique_dir("snapshot");
        let bytes = std::fs::read(fixture::gcc_provider(&dir, "provider")).unwrap();
        (bytes, dir)
    }

    #[test]
    fn from_vec_separates_data_from_attachable_hook() {
        let (bytes, _dir) = provider();
        let snapshot = ElfSnapshot::from_vec(bytes).unwrap();
        assert_eq!(snapshot.abi(), ElfAbi::Lp64);
        assert_eq!(snapshot.interpreter(), None, "a .so names no interpreter");
        assert!(snapshot.table_bounds().table_entries() > 0);
        let hook = snapshot
            .defined_symbol("C_GetFunctionList")
            .unwrap()
            .expect("the provider exports its hook");
        assert!(snapshot.is_executable_offset(hook.file_offset));
        assert!(!snapshot.is_executable_offset(u64::MAX));
        assert_eq!(snapshot.defined_symbol("C_NotThere").unwrap(), None);
    }

    #[test]
    fn constructor_keeps_interpreter_first_error_precedence() {
        let dir = fixture::unique_dir("snapshot-precedence");
        let bytes = std::fs::read(fixture::gcc_exe(&dir, "exe")).unwrap();
        // Doubly corrupt: an unterminated INTERP plus a segment whose
        // file range runs past EOF. The interpreter refusal wins,
        // exactly as the in-tree constructor orders it (interpreter
        // before segment validation).
        let mut patched = bytes.clone();
        let phoff = fixture::get_u64(&patched, 0x20) as usize;
        let phnum = fixture::get_u16(&patched, 0x38) as usize;
        let mut broke_load = false;
        for index in 0..phnum {
            let at = phoff + index * 56;
            let tag = u32::from_le_bytes(patched[at..at + 4].try_into().unwrap());
            if tag == 3 {
                let off = fixture::get_u64(&patched, at + 8) as usize;
                let len = fixture::get_u64(&patched, at + 32) as usize;
                patched[off + len - 1] = b'x';
            }
            if tag == 1 && !broke_load {
                fixture::put_u64(&mut patched, at + 32, u64::MAX / 2);
                broke_load = true;
            }
        }
        assert!(broke_load, "the fixture must carry a load segment");
        assert_eq!(
            ElfSnapshot::from_vec(patched).unwrap_err(),
            ElfError::InterpUnterminated
        );
        // Either defect alone refuses with its own error.
        let mut segment_only = bytes.clone();
        let load = (0..phnum)
            .map(|index| phoff + index * 56)
            .find(|at| u32::from_le_bytes(segment_only[*at..*at + 4].try_into().unwrap()) == 1)
            .expect("the fixture must carry a load segment");
        fixture::put_u64(&mut segment_only, load + 32, u64::MAX / 2);
        assert_eq!(
            ElfSnapshot::from_vec(segment_only).unwrap_err(),
            ElfError::SegmentPastEnd
        );
    }

    #[test]
    fn duplicate_definitions_refuse_unless_identical() {
        let (bytes, _dir) = provider();
        let first = fixture::dynsym_index_of(&bytes, "C_GetFunctionList").unwrap();
        let second = fixture::dynsym_index_of(&bytes, "NSC_GetFunctionList").unwrap();
        // Retarget the second name at the first: same address, same
        // offset — an identical duplicate is silently one fact.
        let mut patched = bytes.clone();
        let first_at = fixture::dynsym_at(&patched, first);
        let second_at = fixture::dynsym_at(&patched, second);
        let name = u32::from_le_bytes(patched[first_at..first_at + 4].try_into().unwrap());
        let addr = fixture::get_u64(&patched, first_at + 8);
        fixture::put_u32(&mut patched, second_at, name);
        fixture::put_u64(&mut patched, second_at + 8, addr);
        let snapshot = ElfSnapshot::from_vec(patched).unwrap();
        assert!(
            snapshot
                .defined_symbol("C_GetFunctionList")
                .unwrap()
                .is_some()
        );
        // A divergent duplicate refuses.
        let mut patched = bytes.clone();
        let second_at = fixture::dynsym_at(&patched, second);
        let addr = fixture::get_u64(&patched, first_at + 8);
        fixture::put_u32(&mut patched, second_at, name);
        fixture::put_u64(&mut patched, second_at + 8, addr + 16);
        let snapshot = ElfSnapshot::from_vec(patched).unwrap();
        assert_eq!(
            snapshot.defined_symbol("C_GetFunctionList").unwrap_err(),
            ElfError::DuplicateSymbol {
                name: "C_GetFunctionList".to_string()
            }
        );
    }

    #[test]
    fn virtual_symbol_accepts_bss_but_requires_a_complete_span() {
        let dir = fixture::unique_dir("snapshot-bss");
        let bytes = std::fs::read(fixture::gcc(
            &dir,
            "bss",
            "char pad[4096];\nunsigned long anchor(void){return 0;}\n",
            &["-shared", "-fPIC", "-Wl,--build-id"],
        ))
        .unwrap();
        let snapshot = ElfSnapshot::from_vec(bytes).unwrap();
        // The first BSS byte is always inside load memory (memsz covers
        // the zero-filled tail); a span no load can hold proves nothing;
        // an overflowing span refuses before any containment check.
        assert!(
            snapshot
                .defined_symbol_virtual_address("pad", 1)
                .unwrap()
                .is_some(),
            "zero-filled BSS is an accepted span"
        );
        assert_eq!(
            snapshot
                .defined_symbol_virtual_address("pad", 1 << 62)
                .unwrap(),
            None
        );
        assert_eq!(
            snapshot
                .defined_symbol_virtual_address("pad", usize::MAX)
                .unwrap_err(),
            ElfError::SymbolRangeOverflow {
                name: "pad".to_string()
            }
        );
    }

    #[test]
    fn virtual_symbol_span_end_is_inclusive() {
        let dir = fixture::unique_dir("snapshot-span-end");
        let bytes = std::fs::read(fixture::gcc(
            &dir,
            "bss",
            "char pad[4096];\nunsigned long anchor(void){return 0;}\n",
            &["-shared", "-fPIC", "-Wl,--build-id"],
        ))
        .unwrap();
        let snapshot = ElfSnapshot::from_vec(bytes.clone()).unwrap();
        let addr = snapshot
            .defined_symbol_virtual_address("pad", 1)
            .unwrap()
            .expect("pad is defined");
        // The load end covering pad, from the program headers.
        let phoff = fixture::get_u64(&bytes, 0x20) as usize;
        let phnum = fixture::get_u16(&bytes, 0x38) as usize;
        let mut end = None;
        for index in 0..phnum {
            let at = phoff + index * 56;
            if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 1 {
                continue;
            }
            let vaddr = fixture::get_u64(&bytes, at + 16);
            let memsz = fixture::get_u64(&bytes, at + 40);
            if vaddr <= addr && addr < vaddr + memsz {
                end = Some(vaddr + memsz);
            }
        }
        let end = end.expect("pad lives in a load");
        let exact = usize::try_from(end - addr).unwrap();
        assert!(
            snapshot
                .defined_symbol_virtual_address("pad", exact)
                .unwrap()
                .is_some(),
            "a span ending exactly at the load end is contained"
        );
        assert_eq!(
            snapshot
                .defined_symbol_virtual_address("pad", exact + 1)
                .unwrap(),
            None,
            "one byte past the load end proves nothing"
        );
    }

    #[test]
    fn executable_ranges_exclude_their_end() {
        let (bytes, _dir) = provider();
        let snapshot = ElfSnapshot::from_vec(bytes.clone()).unwrap();
        let validated = crate::ValidatedObject::parse(&bytes).unwrap();
        let (start, end) = validated.executable_ranges()[0];
        assert!(snapshot.is_executable_offset(start));
        assert!(snapshot.is_executable_offset(end - 1));
        assert!(!snapshot.is_executable_offset(end));
    }

    #[test]
    fn loader_state_address_proves_r_debug() {
        let dir = fixture::unique_dir("snapshot-loader");
        let bytes = std::fs::read(fixture::gcc_rdebug_provider(&dir, "loader", 64)).unwrap();
        let snapshot = ElfSnapshot::from_vec(bytes).unwrap();
        let state = snapshot
            .loader_state_address()
            .unwrap()
            .expect("r_state proves");
        let base = snapshot
            .defined_symbol_virtual_address("_r_debug", 28)
            .unwrap()
            .unwrap();
        assert_eq!(state, base + 24);
        // No _r_debug: None, never an error.
        let (plain, _dir) = provider();
        let snapshot = ElfSnapshot::from_vec(plain).unwrap();
        assert_eq!(snapshot.loader_state_address().unwrap(), None);
        // Near-u64::MAX definition: the inner span addition overflows
        // before any address is proven. (The outer `LoaderStateOverflow`
        // arm is unreachable by construction — the inner size, 28 or 16,
        // always exceeds the added offset, 24 or 12 — and is kept for
        // parity; see MUTATION.md.)
        let mut patched = std::fs::read(fixture::gcc_rdebug_provider(&dir, "loader2", 64)).unwrap();
        let index = fixture::dynsym_index_of(&patched, "_r_debug").unwrap();
        let at = fixture::dynsym_at(&patched, index);
        fixture::put_u64(&mut patched, at + 8, u64::MAX - 10);
        let snapshot = ElfSnapshot::from_vec(patched).unwrap();
        assert_eq!(
            snapshot.loader_state_address().unwrap_err(),
            ElfError::SymbolRangeOverflow {
                name: "_r_debug".to_string()
            }
        );
    }

    #[test]
    fn loader_state_address_uses_the_ilp32_layout() {
        let dir = fixture::unique_dir("snapshot-loader32");
        let bytes = std::fs::read(fixture::gcc(
            &dir,
            "loader32",
            "char _r_debug[64] = {1};\nunsigned long anchor(void){return 0;}\n",
            &["-m32", "-shared", "-fPIC", "-Wl,--build-id"],
        ))
        .unwrap();
        let snapshot = ElfSnapshot::from_vec(bytes).unwrap();
        assert_eq!(snapshot.abi(), ElfAbi::Ilp32);
        let state = snapshot
            .loader_state_address()
            .unwrap()
            .expect("r_state proves");
        let base = snapshot
            .defined_symbol_virtual_address("_r_debug", 16)
            .unwrap()
            .unwrap();
        assert_eq!(state, base + 12);
    }

    #[test]
    fn loader_state_size_is_exact_at_the_segment_end() {
        // Shrink the `_r_debug` load's tail so the 28-byte proof span
        // ends exactly at the segment end: it still proves, and one
        // more byte would not.
        let dir = fixture::unique_dir("snapshot-loader-size");
        let bytes = std::fs::read(fixture::gcc_rdebug_provider(&dir, "loader", 64)).unwrap();
        let snapshot = ElfSnapshot::from_vec(bytes.clone()).unwrap();
        let addr = snapshot
            .defined_symbol_virtual_address("_r_debug", 1)
            .unwrap()
            .unwrap();
        let phoff = fixture::get_u64(&bytes, 0x20) as usize;
        let phnum = fixture::get_u16(&bytes, 0x38) as usize;
        let mut patched = bytes.clone();
        for index in 0..phnum {
            let at = phoff + index * 56;
            if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 1 {
                continue;
            }
            let vaddr = fixture::get_u64(&bytes, at + 16);
            let memsz = fixture::get_u64(&bytes, at + 40);
            if vaddr <= addr && addr + 28 <= vaddr + memsz {
                fixture::put_u64(&mut patched, at + 40, addr + 28 - vaddr);
            }
        }
        let snapshot = ElfSnapshot::from_vec(patched).unwrap();
        assert_eq!(
            snapshot.loader_state_address().unwrap(),
            Some(addr + 24),
            "the exact 28-byte span still proves"
        );
        assert_eq!(
            snapshot
                .defined_symbol_virtual_address("_r_debug", 29)
                .unwrap(),
            None,
            "one byte past the shrunk end proves nothing"
        );
    }

    #[test]
    fn entry_offset_is_an_executable_text_offset() {
        let dir = fixture::unique_dir("snapshot-entry");
        let bytes = std::fs::read(fixture::gcc_exe(&dir, "exe")).unwrap();
        let snapshot = ElfSnapshot::from_vec(bytes).unwrap();
        let offset = snapshot
            .entry_file_offset()
            .unwrap()
            .expect("entry resolves");
        assert!(snapshot.is_executable_offset(offset));
    }

    #[test]
    fn exports_matching_lists_wanted_definitions_only() {
        let (bytes, _dir) = provider();
        let snapshot = ElfSnapshot::from_vec(bytes).unwrap();
        let exports = snapshot
            .exports_matching(&["C_GetFunctionList", "C_NotThere"])
            .unwrap();
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].0, "C_GetFunctionList");
        assert!(snapshot.is_executable_offset(exports[0].1));
    }

    #[test]
    fn examined_name_bytes_clamp_to_the_name_table() {
        // Shortening the section-name table moves the structural charge
        // byte for byte: only examined bytes count, never the whole
        // table, and never more than the table holds.
        let (bytes, _dir) = provider();
        let shstrndx = fixture::get_u16(&bytes, 62) as usize;
        let shoff = fixture::get_u64(&bytes, 0x28) as usize;
        let shentsize = fixture::get_u16(&bytes, 0x3a) as usize;
        let size_at = shoff + shstrndx * shentsize + 32;
        let structural_with = |size: u64| {
            let mut patched = bytes.clone();
            fixture::put_u64(&mut patched, size_at, size);
            ElfSnapshot::from_vec(patched)
                .unwrap()
                .raw_scan_facts(&[], &[])
                .unwrap()
                .structural_bytes
        };
        assert_eq!(structural_with(20) - structural_with(10), 10);
    }

    #[test]
    fn raw_scan_facts_carry_ranges_and_charges() {
        let (bytes, _dir) = provider();
        let len = bytes.len();
        let snapshot = ElfSnapshot::from_vec(bytes).unwrap();
        let facts = snapshot
            .raw_scan_facts(&["C_GetFunctionList"], &["C_GetInterface"])
            .unwrap();
        assert_eq!(facts.abi, ElfAbi::Lp64);
        assert_eq!(facts.exports.len(), 1);
        assert!(!facts.presence_present, "this provider defines no getter");
        assert!(!facts.witness_fault);
        assert!(!facts.excluded_anchor_ranges.is_empty());
        assert!(facts.structural_bytes > 0);
        assert!(facts.structural_bytes <= len as u64);
        assert!(facts.work_units > 0);
    }

    #[test]
    fn interpreter_length_window_is_1_to_4096() {
        let dir = fixture::unique_dir("snapshot-interp-len");
        let bytes = std::fs::read(fixture::gcc_exe(&dir, "exe")).unwrap();
        let (off, len_at) = interp_range(&bytes);
        // Length 4096 parses; 4097 refuses.
        let mut max = bytes.clone();
        let mut content = vec![b'a'; 4096];
        content[0] = b'/';
        content[4095] = 0;
        max[off..off + 4096].copy_from_slice(&content);
        fixture::put_u64(&mut max, len_at, 4096);
        let snapshot = ElfSnapshot::from_vec(max).unwrap();
        assert_eq!(snapshot.interpreter().unwrap().len(), 4095);
        let mut over = bytes.clone();
        let mut content = vec![b'a'; 4097];
        content[0] = b'/';
        content[4096] = 0;
        over[off..off + 4097].copy_from_slice(&content);
        fixture::put_u64(&mut over, len_at, 4097);
        assert_eq!(
            ElfSnapshot::from_vec(over).unwrap_err(),
            ElfError::InterpLength { len: 4097 }
        );
        // A lone NUL names no path.
        let mut empty = bytes.clone();
        empty[off] = 0;
        fixture::put_u64(&mut empty, len_at, 1);
        assert_eq!(
            ElfSnapshot::from_vec(empty).unwrap_err(),
            ElfError::InterpEmptyOrEmbeddedNul
        );
    }

    /// `(file offset, filesz field offset)` of the first `PT_INTERP`.
    fn interp_range(bytes: &[u8]) -> (usize, usize) {
        let phoff = fixture::get_u64(bytes, 0x20) as usize;
        let phnum = fixture::get_u16(bytes, 0x38) as usize;
        for index in 0..phnum {
            let at = phoff + index * 56;
            if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) == 3 {
                return (fixture::get_u64(bytes, at + 8) as usize, at + 32);
            }
        }
        panic!("no interpreter");
    }

    #[test]
    fn two_interpreters_refuse() {
        let dir = fixture::unique_dir("snapshot-interp2");
        let bytes = std::fs::read(fixture::gcc_exe(&dir, "exe")).unwrap();
        let phoff = fixture::get_u64(&bytes, 0x20) as usize;
        let phnum = fixture::get_u16(&bytes, 0x38) as usize;
        let tag_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let interp = (0..phnum)
            .map(|index| phoff + index * 56)
            .find(|at| tag_at(*at) == 3)
            .expect("one interpreter");
        let note = (0..phnum)
            .map(|index| phoff + index * 56)
            .find(|at| tag_at(*at) == 4)
            .expect("one note");
        // Retag a NOTE slot as a second INTERP: same count, no file
        // content touched.
        let mut patched = bytes.clone();
        patched[note..note + 56].copy_from_slice(&bytes[interp..interp + 56]);
        assert_eq!(
            ElfSnapshot::from_vec(patched).unwrap_err(),
            ElfError::MultipleInterp
        );
    }

    #[test]
    fn interpreter_refusals_name_the_defect() {
        let dir = fixture::unique_dir("snapshot-interp");
        let bytes = std::fs::read(fixture::gcc_exe(&dir, "exe")).unwrap();
        let snapshot = ElfSnapshot::from_vec(bytes.clone()).unwrap();
        let interp = snapshot.interpreter().expect("a gcc exe has an interp");
        assert!(interp.starts_with(b"/"), "absolute loader path");
        // Strip the trailing NUL: the snapshot refuses explicitly.
        let mut patched = bytes.clone();
        // Find the PT_INTERP file range via the program headers.
        let phoff = fixture::get_u64(&patched, 0x20) as usize;
        let phnum = fixture::get_u16(&patched, 0x38) as usize;
        for index in 0..phnum {
            let at = phoff + index * 56;
            if u32::from_le_bytes(patched[at..at + 4].try_into().unwrap()) == 3 {
                let off = fixture::get_u64(&patched, at + 8) as usize;
                let len = fixture::get_u64(&patched, at + 32) as usize;
                patched[off + len - 1] = b'x';
            }
        }
        assert_eq!(
            ElfSnapshot::from_vec(patched).unwrap_err(),
            ElfError::InterpUnterminated
        );
    }
}
