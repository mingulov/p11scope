//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;
use crate::fixture;

fn built(tag: &str, build: impl FnOnce(&std::path::Path) -> std::path::PathBuf) -> Vec<u8> {
    let dir = fixture::unique_dir(tag);
    std::fs::read(build(&dir)).unwrap()
}

fn provider(tag: &str) -> Vec<u8> {
    built(tag, |dir| fixture::gcc_provider(dir, "provider"))
}

fn open(tag: &str, bytes: &[u8]) -> std::fs::File {
    let dir = fixture::unique_dir(tag);
    std::fs::File::open(fixture::write_file(&dir, "case.so", bytes)).unwrap()
}

/// The program-header offsets of a 64-bit fixture.
fn headers(bytes: &[u8]) -> impl Iterator<Item = usize> {
    let phoff = fixture::get_u64(bytes, 0x20) as usize;
    let phnum = fixture::get_u16(bytes, 0x38) as usize;
    (0..phnum).map(move |index| phoff + index * 56)
}

fn tag_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[test]
fn two_interpreters_refuse() {
    let bytes = built("snapshot-interp2", |dir| fixture::gcc_exe(dir, "exe"));
    let interp = headers(&bytes)
        .find(|at| tag_at(&bytes, *at) == 3)
        .expect("one interpreter");
    let note = headers(&bytes)
        .find(|at| tag_at(&bytes, *at) == 4)
        .expect("one note");
    // Retag a NOTE slot as a second INTERP: same count, no file content
    // touched.
    let mut patched = bytes.clone();
    patched[note..note + 56].copy_from_slice(&bytes[interp..interp + 56]);
    assert_eq!(
        ElfSnapshot::from_data(patched).unwrap_err(),
        "ELF contains more than one PT_INTERP segment"
    );
}

#[test]
fn interpreter_length_window_is_1_to_4096() {
    let bytes = built("snapshot-interp-len", |dir| fixture::gcc_exe(dir, "exe"));
    let at = headers(&bytes)
        .find(|at| tag_at(&bytes, *at) == 3)
        .expect("one interpreter");
    let (off, len_at) = (fixture::get_u64(&bytes, at + 8) as usize, at + 32);
    let patched = |len: usize| {
        let mut patched = bytes.clone();
        let mut content = vec![b'a'; len];
        content[0] = b'/';
        content[len - 1] = 0;
        patched[off..off + len].copy_from_slice(&content);
        fixture::put_u64(&mut patched, len_at, len as u64);
        patched
    };
    let snapshot = ElfSnapshot::from_data(patched(4096)).unwrap();
    assert_eq!(snapshot.interpreter.clone().unwrap().len(), 4095);
    assert_eq!(
        ElfSnapshot::from_data(patched(4097)).unwrap_err(),
        "PT_INTERP length 4097 is outside 1..=4096"
    );
    // A lone NUL names no path.
    let mut empty = bytes.clone();
    empty[off] = 0;
    fixture::put_u64(&mut empty, len_at, 1);
    assert_eq!(
        ElfSnapshot::from_data(empty).unwrap_err(),
        "PT_INTERP contains an empty path or embedded NUL"
    );
}

#[test]
fn virtual_symbol_span_end_is_inclusive() {
    let bytes = built("snapshot-span-end", |dir| {
        fixture::gcc(
            dir,
            "bss",
            "char pad[4096];\nunsigned long anchor(void){return 0;}\n",
            &["-shared", "-fPIC", "-Wl,--build-id"],
        )
    });
    let snapshot = ElfSnapshot::from_data(bytes.clone()).unwrap();
    let addr = snapshot
        .defined_symbol_virtual_address("pad", 1)
        .unwrap()
        .expect("pad is defined");
    // The load end covering pad, from the program headers.
    let end = headers(&bytes)
        .filter(|at| tag_at(&bytes, *at) == 1)
        .find_map(|at| {
            let vaddr = fixture::get_u64(&bytes, at + 16);
            let memsz = fixture::get_u64(&bytes, at + 40);
            (vaddr <= addr && addr < vaddr + memsz).then_some(vaddr + memsz)
        })
        .expect("pad lives in a load");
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
    let bytes = provider("snapshot-ranges");
    let snapshot = ElfSnapshot::from_data(bytes).unwrap();
    let (start, end) = snapshot.executable_ranges[0];
    assert!(snapshot.is_executable_offset(start));
    assert!(snapshot.is_executable_offset(end - 1));
    assert!(!snapshot.is_executable_offset(end));
}

#[test]
fn defined_symbol_skips_segment_end_addresses() {
    let bytes = provider("snapshot-end");
    let expected = ElfSnapshot::from_data(bytes.clone())
        .unwrap()
        .defined_symbol("C_GetFunctionList")
        .unwrap();
    // The first byte past the file-backed end of a load with a zero-filled
    // tail: contained in memory, untranslatable to a file offset. The
    // dynamic entry is skipped, so the static-table fact stands.
    let (vaddr, filesz) = headers(&bytes)
        .filter(|at| tag_at(&bytes, *at) == 1)
        .find_map(|at| {
            let filesz = fixture::get_u64(&bytes, at + 32);
            (filesz < fixture::get_u64(&bytes, at + 40))
                .then(|| (fixture::get_u64(&bytes, at + 16), filesz))
        })
        .expect("a load with a zero-filled tail");
    let mut patched = bytes.clone();
    let index = fixture::dynsym_index_of(&patched, "C_GetFunctionList").unwrap();
    let at = fixture::dynsym_at(&patched, index);
    fixture::put_u64(&mut patched, at + 8, vaddr + filesz);
    let snapshot = ElfSnapshot::from_data(patched).unwrap();
    assert_eq!(
        snapshot.defined_symbol("C_GetFunctionList").unwrap(),
        expected
    );
}

#[test]
fn function_starts_require_text_kind() {
    let bytes = provider("snapshot-kind");
    // Retype the hook as data and slide it one byte into the function body
    // (no entry there, so no unwind proof either): the starts set must not
    // gain the slid offset.
    let mut patched = bytes.clone();
    let index = fixture::dynsym_index_of(&patched, "C_GetFunctionList").unwrap();
    let at = fixture::dynsym_at(&patched, index);
    patched[at + 4] = (patched[at + 4] & 0xf0) | 1; // STT_OBJECT
    let addr = fixture::get_u64(&patched, at + 8);
    fixture::put_u64(&mut patched, at + 8, addr + 1);
    let starts = |bytes: &[u8]| {
        let (object, _, _) = crate::classified_validated_object(bytes).unwrap();
        crate::function_starts_in_object(&object)
    };
    assert_eq!(
        starts(&bytes),
        starts(&patched),
        "a data symbol adds no function start"
    );
}

#[test]
fn examined_name_bytes_clamp_to_the_name_table() {
    // Shortening the section-name table moves the structural charge byte
    // for byte: only examined bytes count, never the whole table, and
    // never more than the table holds.
    let bytes = provider("snapshot-names");
    let shstrndx = fixture::get_u16(&bytes, 62) as usize;
    let shoff = fixture::get_u64(&bytes, 0x28) as usize;
    let shentsize = fixture::get_u16(&bytes, 0x3a) as usize;
    let size_at = shoff + shstrndx * shentsize + 32;
    let structural_with = |size: u64| {
        let mut patched = bytes.clone();
        fixture::put_u64(&mut patched, size_at, size);
        crate::raw_scan_facts_from_bytes_with_names(
            &patched,
            &[],
            &[],
            None,
            &mut crate::ProofMeter::for_test(),
        )
        .unwrap()
        .structural_bytes
    };
    assert_eq!(structural_with(20) - structural_with(10), 10);
}

#[test]
fn overlapping_tables_past_the_file_refuse_as_unproven() {
    // Overlapping dynamic tables whose raw sizes exceed the file: the
    // exports witness is incomplete and the query refuses.
    let bytes = provider("snapshot-overlap");
    let len = bytes.len() as u64;
    let shoff = fixture::get_u64(&bytes, 0x28) as usize;
    let shentsize = fixture::get_u16(&bytes, 0x3a) as usize;
    let shnum = fixture::get_u16(&bytes, 0x3c) as usize;
    let mut patched = bytes.clone();
    for index in 0..shnum {
        let at = shoff + index * shentsize;
        let kind = u32::from_le_bytes(patched[at + 4..at + 8].try_into().unwrap());
        if kind == 11 || kind == 3 {
            let off = fixture::get_u64(&patched, at + 24);
            // Whole entries only, so the parser still reads them.
            fixture::put_u64(&mut patched, at + 32, (len - off) / 24 * 24);
        }
    }
    let file = open("snapshot-overlap-file", &patched);
    assert_eq!(
        crate::read_export_facts(&file, &[], &mut crate::ProofMeter::for_test()).unwrap_err(),
        "export facts unproven: the exports witness is incomplete; exports are unproven",
        "overlapping tables past the file refuse"
    );
}

#[test]
fn corrupt_dynamic_strings_refuse_with_named_errors() {
    let bytes = built("snapshot-needed", |dir| {
        fixture::gcc_libc_provider(dir, "libcuser")
    });
    let needed = |bytes: &[u8]| {
        crate::needed_libraries(
            &open("snapshot-needed-file", bytes),
            &mut crate::ProofMeter::for_test(),
        )
    };
    assert_eq!(needed(&bytes).unwrap(), vec!["libc.so.6".to_string()]);
    // The dynamic table is read from its section: a NEEDED offset past the
    // linked string table cannot be read.
    let sections = fixture::section_headers(&bytes);
    let dynamic = sections
        .iter()
        .find(|(kind, _, _, _)| *kind == 6)
        .expect("a dynamic section");
    let (dyn_off, dyn_size) = (dynamic.1, dynamic.2);
    let mut patched = bytes.clone();
    for entry in (0..dyn_size).step_by(16) {
        if fixture::get_u64(&patched, dyn_off + entry) == 1 {
            fixture::put_u64(&mut patched, dyn_off + entry + 8, 0xffffff);
        }
    }
    assert_eq!(needed(&patched).unwrap_err(), "invalid DT_NEEDED string");
    // A dynamic section linked nowhere refuses as a corrupt table.
    let shoff = fixture::get_u64(&bytes, 0x28) as usize;
    let shentsize = fixture::get_u16(&bytes, 0x3a) as usize;
    let shnum = fixture::get_u16(&bytes, 0x3c) as usize;
    let mut patched = bytes.clone();
    for index in 0..shnum {
        let at = shoff + index * shentsize;
        if u32::from_le_bytes(patched[at + 4..at + 8].try_into().unwrap()) == 6 {
            fixture::put_u32(&mut patched, at + 40, 9999);
        }
    }
    assert_eq!(needed(&patched).unwrap_err(), "invalid ELF dynamic table");
    // A non-UTF-8 NEEDED name refuses explicitly.
    let mut patched = bytes.clone();
    let needle = b"libc.so.6";
    let mut found = false;
    for window in 0..patched.len().saturating_sub(needle.len()) {
        if patched[window..window + needle.len()] == *needle {
            patched[window] = 0xFF;
            found = true;
        }
    }
    assert!(found, "the NEEDED name occurs in the file");
    assert!(needed(&patched).unwrap_err().contains("UTF-8"));
}

#[test]
fn a_directory_refuses_before_any_read() {
    let dir = fixture::unique_dir("snapshot-dir");
    let file = std::fs::File::open(&dir).unwrap();
    let meter = &mut crate::ProofMeter::for_test();
    assert_eq!(
        crate::read_export_facts(&file, &[], meter).unwrap_err(),
        "not a regular file"
    );
    assert_eq!(
        crate::needed_libraries(&file, meter).unwrap_err(),
        "not a regular file"
    );
}
