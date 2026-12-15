//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `read_elf_needed` reads loader memory through the one loader view.
use super::fixture::*;
use super::*;

fn read(bytes: &[u8]) -> Result<ElfNeeded, ElfReadFailure> {
    let dir = tempfile::tempdir().unwrap();
    let file = File::open(write_elf(dir.path(), "case", bytes)).unwrap();
    read_elf_needed(&file, &mut 0, 0)
}

/// Savant 2 / Devin F1: an overlapping `PT_LOAD` over the string table
/// (file-backed, or zero fill), or a dynamic array the loader reads at
/// another address, is malformed: never names read from bytes the
/// loader does not map there. The unpatched twin names its library.
#[test]
fn elf_needed_unplain_loader_view_is_malformed() {
    let bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    assert_eq!(read(&bytes).unwrap().needed, vec![b"libprov.so.1".to_vec()]);
    // The 64-bit builder: PT_LOAD at 64, PT_DYNAMIC at 120 (p_vaddr at
    // +16), two program headers (count at 56).
    let strtab = bytes.len() as u64 - 14;
    let mut overlapping = Vec::new();
    for filesz in [0x10u64, 0] {
        let mut patched = bytes.clone();
        // A third header (reusing the dynamic array's leading bytes
        // would break the parse): append it and point e_phoff there.
        let phoff = patched.len() as u64;
        let mut phdr = vec![0u8; 3 * 56];
        phdr[..112].copy_from_slice(&bytes[64..176]);
        phdr[112..116].copy_from_slice(&1u32.to_le_bytes());
        phdr[120..128].copy_from_slice(&0u64.to_le_bytes());
        phdr[128..136].copy_from_slice(&strtab.to_le_bytes());
        phdr[144..152].copy_from_slice(&filesz.to_le_bytes());
        phdr[152..160].copy_from_slice(&0x10u64.to_le_bytes());
        patched.extend_from_slice(&phdr);
        patched[32..40].copy_from_slice(&phoff.to_le_bytes());
        patched[56..58].copy_from_slice(&3u16.to_le_bytes());
        overlapping.push(patched);
    }
    let mut moved = bytes.clone();
    let vaddr = u64::from_le_bytes(moved[136..144].try_into().unwrap());
    moved[136..144].copy_from_slice(&(vaddr + 0x10_0000).to_le_bytes());
    for (index, case) in overlapping.iter().chain([&moved]).enumerate() {
        assert_eq!(read(case), Err(ElfReadFailure::Malformed), "case {index}");
    }
}

/// Devin fix10 F2: a second `PT_DYNAMIC` (glibc keeps the last, this
/// reader the first) is malformed, never names from the first array.
#[test]
fn elf_needed_second_dynamic_segment_is_malformed() {
    let bytes = build_elf(&ElfSpec::exe(&[b"libprov.so.1"]));
    let phoff = bytes.len() as u64;
    let mut patched = bytes.clone();
    // PT_LOAD at 64, PT_DYNAMIC at 120: append both plus a copy of
    // the PT_DYNAMIC and point e_phoff there.
    let mut phdr = bytes[64..176].to_vec();
    phdr.extend_from_slice(&bytes[120..176]);
    patched.extend_from_slice(&phdr);
    patched[32..40].copy_from_slice(&phoff.to_le_bytes());
    patched[56..58].copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(read(&patched), Err(ElfReadFailure::Malformed));
    // The twin: the same relocated table with one PT_DYNAMIC names it.
    let mut single = patched.clone();
    single[56..58].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        read(&single).unwrap().needed,
        vec![b"libprov.so.1".to_vec()]
    );
}
