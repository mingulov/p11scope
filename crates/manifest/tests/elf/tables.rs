//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Table-cap, bounds-probe and flood refusal twins for the ELF facts.
use super::*;

fn program_table_reason(table_bytes: u64) -> String {
    format!("ELF program-header table is {table_bytes} bytes; limit is 65536")
}

fn section_table_reason(table_bytes: u64) -> String {
    format!("ELF section-header table is {table_bytes} bytes; limit is 1048576")
}

/// Minimal synthetic ELF64: `phnum` zero program headers at offset 64,
/// no section table. Zero headers are PT_NULL, so the legacy parser
/// accepts any count — only the table gate refuses the over-cap file.
fn write_many_phdr_elf(path: &Path, phnum: u16) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[56..58].copy_from_slice(&phnum.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(64 + phnum as usize * 56, 0);
    std::fs::write(path, bytes).unwrap();
}

/// Minimal synthetic ELF64: `shnum` section headers at offset 64
/// (section 0 null, section 1 a string table, the rest SHT_NULL), no
/// program headers. Any section table needs its string table: the
/// parser refuses a zero `e_shstrndx` with sections present.
fn write_many_shdr_elf(path: &Path, shnum: u16) {
    assert!(shnum >= 2, "the table needs section 0 and a string table");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&shnum.to_le_bytes());
    header[62..64].copy_from_slice(&1u16.to_le_bytes());
    let table_end = 64 + shnum as usize * 64;
    let mut bytes = header.to_vec();
    bytes.resize(table_end, 0);
    // Section 1: SHT_STRTAB over the 11 string bytes past the table.
    bytes[64 + 64 + 4..64 + 64 + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[64 + 64 + 24..64 + 64 + 32].copy_from_slice(&(table_end as u64).to_le_bytes());
    bytes[64 + 64 + 32..64 + 64 + 40].copy_from_slice(&11u64.to_le_bytes());
    bytes.extend_from_slice(b"\0.shstrtab\0");
    std::fs::write(path, bytes).unwrap();
}

/// Synthetic ELF64 with `e_phnum == PN_XNUM`: the real program count
/// rides section 0's `sh_info`. The file holds only the header and
/// section 0: an over-cap count refuses on the counts alone.
fn write_extended_phnum_elf(path: &Path, real_phnum: u32) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&128u64.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut section0 = [0u8; 64];
    section0[44..48].copy_from_slice(&real_phnum.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&section0);
    std::fs::write(path, bytes).unwrap();
}

/// Synthetic ELF64 with `e_shnum == 0` and a section table present:
/// the real section count rides section 0's `sh_size`.
fn write_extended_shnum_elf(path: &Path, real_shnum: u64) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut section0 = [0u8; 64];
    section0[32..40].copy_from_slice(&real_shnum.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&section0);
    std::fs::write(path, bytes).unwrap();
}

/// Minimal synthetic ELF32 (i386): `phnum` zero program headers at
/// offset 52, no section table.
fn write_many_phdr_elf32(path: &Path, phnum: u16) {
    let mut header = [0u8; 52];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 1;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&3u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[28..32].copy_from_slice(&52u32.to_le_bytes());
    header[40..42].copy_from_slice(&52u16.to_le_bytes());
    header[42..44].copy_from_slice(&32u16.to_le_bytes());
    header[44..46].copy_from_slice(&phnum.to_le_bytes());
    header[46..48].copy_from_slice(&40u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(52 + phnum as usize * 32, 0);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn program_table_over_64kib_refuses_on_every_entry_point() {
    use scopekit_elf::{needed_libraries, read_raw_scan_facts_bounded};
    let d = tmp("elf-table-cap-phdr");
    let path = d.join("many-phdr.so");
    write_many_phdr_elf(&path, 2048);
    let expected = program_table_reason(2048 * 56);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m
        ))
        .unwrap_err(),
        expected
    );
    assert_eq!(
        metered(|m| read_export_facts(&file, &[], m)).unwrap_err(),
        expected
    );
    assert_eq!(ElfSnapshot::read(&file).unwrap_err(), expected);
    assert_eq!(
        metered(|m| needed_libraries(&file, m)).unwrap_err(),
        expected
    );
}

#[test]
fn program_table_at_64kib_parses_and_one_entry_over_refuses() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-phdr-edge");
    // 1170 * 56 = 65520: the largest table at or under the cap.
    let admitted = d.join("phdr-edge-ok.so");
    write_many_phdr_elf(&admitted, 1170);
    let file = std::fs::File::open(&admitted).unwrap();
    let facts = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap();
    assert!(facts.exports.is_empty());
    // 1171 * 56 = 65576: one entry over the cap refuses.
    let refused = d.join("phdr-edge-no.so");
    write_many_phdr_elf(&refused, 1171);
    let file = std::fs::File::open(&refused).unwrap();
    assert_eq!(
        metered(|m| read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m
        ))
        .unwrap_err(),
        program_table_reason(1171 * 56)
    );
}

#[test]
fn section_table_over_1mib_refuses_on_every_entry_point() {
    use scopekit_elf::{needed_libraries, read_raw_scan_facts_bounded};
    let d = tmp("elf-table-cap-shdr");
    let path = d.join("many-shdr.so");
    write_many_shdr_elf(&path, 16385);
    let expected = section_table_reason(16385 * 64);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m
        ))
        .unwrap_err(),
        expected
    );
    assert_eq!(
        metered(|m| read_export_facts(&file, &[], m)).unwrap_err(),
        expected
    );
    assert_eq!(ElfSnapshot::read(&file).unwrap_err(), expected);
    assert_eq!(
        metered(|m| needed_libraries(&file, m)).unwrap_err(),
        expected
    );
}

#[test]
fn section_table_at_1mib_parses_and_one_entry_over_refuses() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-shdr-edge");
    // 16384 * 64 = 1048576: exactly the cap, admitted.
    let admitted = d.join("shdr-edge-ok.so");
    write_many_shdr_elf(&admitted, 16384);
    let file = std::fs::File::open(&admitted).unwrap();
    let facts = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap();
    assert!(facts.exports.is_empty());
    let refused = d.join("shdr-edge-no.so");
    write_many_shdr_elf(&refused, 16385);
    let file = std::fs::File::open(&refused).unwrap();
    assert_eq!(
        metered(|m| read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m
        ))
        .unwrap_err(),
        section_table_reason(16385 * 64)
    );
}

#[test]
fn extended_program_count_in_section0_is_gated() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-pnxum");
    let path = d.join("pnxnum.so");
    write_extended_phnum_elf(&path, 100_000);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m
        ))
        .unwrap_err(),
        program_table_reason(100_000 * 56)
    );
}

#[test]
fn extended_section_count_in_section0_is_gated() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-shnum0");
    let path = d.join("shnum0.so");
    write_extended_shnum_elf(&path, 100_000);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m
        ))
        .unwrap_err(),
        section_table_reason(100_000 * 64)
    );
}

/// Small extended counts parse: the gate refuses over-cap tables,
/// never the extended encoding itself. `e_shnum == 0` with three
/// real sections (null, string table, null).
#[test]
fn extended_section_count_small_parses() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-shnum0-ok");
    let path = d.join("shnum0-ok.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[62..64].copy_from_slice(&1u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(64 + 3 * 64, 0);
    bytes[64 + 32..64 + 40].copy_from_slice(&3u64.to_le_bytes());
    bytes[128 + 4..128 + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[128 + 24..128 + 32].copy_from_slice(&256u64.to_le_bytes());
    bytes[128 + 32..128 + 40].copy_from_slice(&11u64.to_le_bytes());
    bytes.extend_from_slice(b"\0.shstrtab\0");
    std::fs::write(&path, bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let facts = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap();
    assert!(facts.exports.is_empty());
}

/// Small extended program count parses: `e_phnum == PN_XNUM` with
/// two real program headers plus the section-0 count carrier.
#[test]
fn extended_program_count_small_parses() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-pnxnum-ok");
    let path = d.join("pnxnum-ok.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&192u64.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[62..64].copy_from_slice(&1u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(192 + 2 * 56, 0);
    bytes[64 + 32..64 + 40].copy_from_slice(&2u64.to_le_bytes());
    bytes[64 + 44..64 + 48].copy_from_slice(&2u32.to_le_bytes());
    bytes[128 + 4..128 + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[128 + 24..128 + 32].copy_from_slice(&304u64.to_le_bytes());
    bytes[128 + 32..128 + 40].copy_from_slice(&11u64.to_le_bytes());
    bytes.extend_from_slice(b"\0.shstrtab\0");
    std::fs::write(&path, bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let facts = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap();
    assert!(facts.exports.is_empty());
}

#[test]
fn elf32_program_table_is_gated() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-32");
    let path = d.join("many-phdr32.so");
    write_many_phdr_elf32(&path, 3000);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m
        ))
        .unwrap_err(),
        program_table_reason(3000 * 32)
    );
}

/// Synthetic ELF64 with `e_phnum == PN_XNUM` (the real count rides
/// section 0's `sh_info`) but a zero `e_phentsize`: the byte cap
/// computes 0 while the count stays billion-scale. The parser
/// refuses the entry size, so the gate must admit with zero program
/// entries instead of charging a walk that never happens.
fn write_zero_phentsize_xnum_elf(path: &Path, real_phnum: u32) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&128u64.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&0u16.to_le_bytes());
    header[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut section0 = [0u8; 64];
    section0[44..48].copy_from_slice(&real_phnum.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&section0);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn zero_phentsize_with_pn_xnum_charges_no_program_entries() {
    use scopekit_elf::{read_raw_scan_facts_bounded, read_table_bounds};
    let d = tmp("elf-table-cap-zero-phentsize");
    let path = d.join("zero-phentsize.so");
    write_zero_phentsize_xnum_elf(&path, u32::MAX);
    let file = std::fs::File::open(&path).unwrap();
    let bounds = read_table_bounds(&file).0.unwrap();
    assert_eq!(bounds.program_entries, 0);
    assert_eq!(bounds.program_table_bytes, 0);
    assert_eq!(bounds.table_entries(), bounds.section_entries);
    // The file itself is still refused (the legacy parser fails
    // fast on the entry size) — as its own file, never as an
    // over-cap table and never with a pass-stopping charge.
    let refused = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap_err();
    assert!(
        !scopekit_elf::is_table_cap_reason(&refused),
        "zero-size tables are a corrupt file, not an over-cap table: {refused}"
    );
}

#[test]
fn zero_shentsize_charges_no_section_entries() {
    use scopekit_elf::read_table_bounds;
    let d = tmp("elf-table-cap-zero-shentsize");
    let path = d.join("zero-shentsize.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&0u16.to_le_bytes());
    header[60..62].copy_from_slice(&1000u16.to_le_bytes());
    std::fs::write(&path, header).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let bounds = read_table_bounds(&file).0.unwrap();
    assert_eq!(bounds.section_entries, 0);
    assert_eq!(bounds.section_table_bytes, 0);
    assert_eq!(bounds.table_entries(), bounds.program_entries);
}

/// The header probe moves at most 128 bytes however large the file:
/// the 64-byte header, plus section 0 only when the extended counts
/// are used. Both the actual reads and the reported charge basis.
#[test]
fn table_probe_reads_only_the_header_and_section0() {
    use scopekit_elf::read_table_bounds_with;
    use std::os::unix::fs::FileExt as _;
    let d = tmp("elf-table-cap-probe");
    let direct = d.join("direct.so");
    write_many_phdr_elf(&direct, 2048);
    let file = std::fs::File::open(&direct).unwrap();
    let file_len = file.metadata().unwrap().len();
    let mut moved = 0usize;
    let mut calls = 0u32;
    let (outcome, reported) = read_table_bounds_with(
        |buf, offset| {
            calls += 1;
            let read = file.read_at(buf, offset).unwrap();
            moved += read;
            Ok(read)
        },
        file_len,
    );
    assert!(outcome.is_err());
    assert_eq!(moved, 64);
    assert_eq!(reported, 64);
    assert_eq!(calls, 1);
    let extended = d.join("extended.so");
    write_extended_phnum_elf(&extended, 100_000);
    let file = std::fs::File::open(&extended).unwrap();
    let file_len = file.metadata().unwrap().len();
    let mut moved = 0usize;
    let mut calls = 0u32;
    let (outcome, reported) = read_table_bounds_with(
        |buf, offset| {
            calls += 1;
            let read = file.read_at(buf, offset).unwrap();
            moved += read;
            Ok(read)
        },
        file_len,
    );
    assert!(outcome.is_err());
    assert_eq!(moved, 128);
    assert_eq!(reported, 128);
    assert_eq!(calls, 2);
}

#[test]
fn corrupt_headers_keep_their_legacy_refusals() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-legacy");
    // Zeroes: not parseable, never a table refusal.
    let zeros = d.join("zeros.so");
    std::fs::write(&zeros, vec![0u8; 4096]).unwrap();
    let file = std::fs::File::open(&zeros).unwrap();
    let error = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap_err();
    assert!(
        error.contains("not parseable") && !error.contains("table is"),
        "legacy refusal stands: {error}"
    );
    // Big-endian: the gate must not misread the counts.
    let big = d.join("bigendian.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 2;
    header[6] = 1;
    std::fs::write(&big, header).unwrap();
    let file = std::fs::File::open(&big).unwrap();
    let error = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap_err();
    assert!(
        error.contains("little-endian") && !error.contains("table is"),
        "legacy refusal stands: {error}"
    );
    // Foreign machine with small tables: the ABI refusal stands.
    let arm = d.join("arm.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&183u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    std::fs::write(&arm, header).unwrap();
    let file = std::fs::File::open(&arm).unwrap();
    let error = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .unwrap_err();
    assert!(
        error.contains("conventional x86") && !error.contains("table is"),
        "legacy refusal stands: {error}"
    );
}

// ---- C1: non-ELF and big-endian refuse before any parse --------------------

/// Sparse Mach-O 64 with `nsects` section headers: the header and one
/// LC_SEGMENT_64 command are written (104 bytes, one block on disk),
/// the section headers are a sparse hole of zeros. Without the gate
/// the Mach-O parse builds one entry per section (16M sections is
/// 1.34 GB logical, 653 MB anonymous in the reviewer's probe).
fn write_sparse_macho(path: &Path, nsects: u32) {
    let mut header = [0u8; 32];
    header[0..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
    header[4..8].copy_from_slice(&0x01000007u32.to_le_bytes());
    header[8..12].copy_from_slice(&3u32.to_le_bytes());
    header[12..16].copy_from_slice(&2u32.to_le_bytes());
    header[16..20].copy_from_slice(&1u32.to_le_bytes());
    let sizeofcmds = 72u32.saturating_add(nsects.saturating_mul(80));
    header[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    let mut segment = [0u8; 72];
    segment[0..4].copy_from_slice(&0x19u32.to_le_bytes());
    segment[4..8].copy_from_slice(&sizeofcmds.to_le_bytes());
    segment[56..60].copy_from_slice(&5u32.to_le_bytes());
    segment[60..64].copy_from_slice(&5u32.to_le_bytes());
    segment[64..68].copy_from_slice(&nsects.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&segment).unwrap();
    out.flush().unwrap();
    drop(out);
    let logical = 32u64
        .saturating_add(72)
        .saturating_add(u64::from(nsects).saturating_mul(80));
    file.set_len(logical).unwrap();
}

/// Sparse big-endian ELF64 with `real_shnum` sections via the extended
/// encoding (`e_shnum == 0`, count in section 0's BE `sh_size`): the
/// header and section 0 are written (128 bytes), the section table is
/// a sparse hole. Without the gate the ELF parse walks the table
/// three times (67M sections is 4 GiB logical, 2.9 s in the probe).
fn write_sparse_bigendian_elf(path: &Path, real_shnum: u64) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 2;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_be_bytes());
    header[18..20].copy_from_slice(&62u16.to_be_bytes());
    header[20..24].copy_from_slice(&1u32.to_be_bytes());
    header[40..48].copy_from_slice(&64u64.to_be_bytes());
    header[52..54].copy_from_slice(&64u16.to_be_bytes());
    header[54..56].copy_from_slice(&56u16.to_be_bytes());
    header[58..60].copy_from_slice(&64u16.to_be_bytes());
    let mut section0 = [0u8; 64];
    section0[32..40].copy_from_slice(&real_shnum.to_be_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&section0).unwrap();
    out.flush().unwrap();
    drop(out);
    let logical = 64u64.saturating_add(real_shnum.saturating_mul(64));
    file.set_len(logical).unwrap();
}

/// C1: a sparse Mach-O refuses in the gate with header-only reads,
/// never reaching the section-list parse. Keeps the legacy text.
#[test]
fn sparse_macho_refuses_before_parse_with_header_only_reads() {
    use scopekit_elf::read_table_bounds_with;
    let d = tmp("elf-c1-macho");
    let path = d.join("sparse-macho");
    write_sparse_macho(&path, 2_000_000);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let mut moved = 0usize;
    let mut calls = 0u32;
    let (outcome, reported) = read_table_bounds_with(
        |buf, offset| {
            calls += 1;
            let read = file.read_at(buf, offset).unwrap();
            moved += read;
            Ok(read)
        },
        file_len,
    );
    let error = outcome.unwrap_err();
    assert!(
        error.contains("not an ELF object") && error.contains("MachO"),
        "legacy text stands: {error}"
    );
    assert_eq!(moved, 64);
    assert_eq!(reported, 64);
    assert_eq!(calls, 1);
}

/// C1: a sparse big-endian ELF refuses in the gate with header-only
/// reads, never walking the section table. The extended count rides
/// section 0, but the big-endian entry sizes misread as little-endian
/// never match, so only the header moves. Keeps the legacy text.
#[test]
fn sparse_bigendian_elf_refuses_before_parse_with_header_only_reads() {
    use scopekit_elf::read_table_bounds_with;
    let d = tmp("elf-c1-bigendian");
    let path = d.join("sparse-bigendian.so");
    write_sparse_bigendian_elf(&path, 10_000_000);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let mut moved = 0usize;
    let mut calls = 0u32;
    let (outcome, reported) = read_table_bounds_with(
        |buf, offset| {
            calls += 1;
            let read = file.read_at(buf, offset).unwrap();
            moved += read;
            Ok(read)
        },
        file_len,
    );
    let error = outcome.unwrap_err();
    assert!(
        error.contains("little-endian") && !error.contains("table is"),
        "legacy refusal stands: {error}"
    );
    assert_eq!(moved, 64);
    assert_eq!(reported, 64);
    assert_eq!(calls, 1);
}

// ---- fix3: pandoc-sized spans admit (no fixed 8 MiB cap) --------------------

/// Sparse ELF64 with pandoc-sized dynamic spans: `.dynsym` 11,497,776 B
/// at offset 4096 linked to `.dynstr` 43,660,724 B, plus a tiny
/// `.shstrtab`. Total spans 55,158,500 B fit a 64 MiB window. Sparse
/// hole, so 4 KiB on disk for a 55 MB file.
fn write_pandoc_sized_dynsym_elf(path: &Path) {
    const DYNSYM_BYTES: u64 = 11_497_776;
    const DYNSTR_BYTES: u64 = 43_660_724;
    const DYNSYM_OFF: u64 = 4096;
    const DYNSTR_OFF: u64 = DYNSYM_OFF + DYNSYM_BYTES;
    const SHSTRTAB_OFF: u64 = 320;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&4u16.to_le_bytes());
    header[62..64].copy_from_slice(&3u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[4..8].copy_from_slice(&11u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&DYNSYM_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&DYNSYM_BYTES.to_le_bytes());
    shdr1[40..44].copy_from_slice(&2u32.to_le_bytes());
    shdr1[48..56].copy_from_slice(&8u64.to_le_bytes());
    shdr1[56..64].copy_from_slice(&24u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr2[24..32].copy_from_slice(&DYNSTR_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&DYNSTR_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr3 = [0u8; 64];
    shdr3[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr3[24..32].copy_from_slice(&SHSTRTAB_OFF.to_le_bytes());
    shdr3[32..40].copy_from_slice(&11u64.to_le_bytes());
    shdr3[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&shdr3).unwrap();
    out.write_all(b"\0.shstrtab\0").unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(DYNSTR_OFF + DYNSTR_BYTES).unwrap();
}

/// Sparse ELF64 with a 2 GiB `.shstrtab` hole (tiny tables, 4 KiB on
/// disk): section 1 is a 16-byte ALLOC PROGBITS, section 2 is the
/// 2 GiB STRTAB the header names as the section-name table.
fn write_sparse_huge_shstrtab_elf(path: &Path) {
    const SHSTRTAB_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    const SHSTRTAB_OFF: u64 = 4096;
    const PROGBITS_OFF: u64 = 256;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&3u16.to_le_bytes());
    header[62..64].copy_from_slice(&2u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[0..4].copy_from_slice(&1u32.to_le_bytes());
    shdr1[4..8].copy_from_slice(&1u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&PROGBITS_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&16u64.to_le_bytes());
    shdr1[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[24..32].copy_from_slice(&SHSTRTAB_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&SHSTRTAB_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&[0u8; 16]).unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(SHSTRTAB_OFF + SHSTRTAB_BYTES).unwrap();
}

/// fix3: pandoc-sized spans admit on every already-read path: the
/// snapshot, the pin, and the demand-paged facts all parse the
/// 11.5 MB / 43.7 MB spans instead of refusing them for size.
#[test]
fn pandoc_sized_spans_admit_on_snapshot_pin_and_mmap() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-pandoc-spans");
    let path = d.join("pandoc-sized.so");
    write_pandoc_sized_dynsym_elf(&path);
    let file = std::fs::File::open(&path).unwrap();
    ElfSnapshot::read(&file).expect("the snapshot must admit pandoc-sized spans");
    p11scope_manifest::identity::inspect_file(&file)
        .expect("the pin must admit pandoc-sized spans");
    metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .expect("the mmap facts must admit pandoc-sized spans");
}

/// fix3: a 2 GiB sparse `.shstrtab` charges only the examined name
/// bytes, never the whole table: the structural charge stays under
/// 1 MiB for a 2 GiB file.
#[test]
fn huge_shstrtab_charges_only_examined_name_bytes() {
    use scopekit_elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-huge-shstrtab-charge");
    let path = d.join("huge-shstrtab.so");
    write_sparse_huge_shstrtab_elf(&path);
    let file = std::fs::File::open(&path).unwrap();
    let facts = metered(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    })
    .expect("a huge shstrtab must not refuse the parse");
    assert!(
        facts.structural_bytes < 1 << 20,
        "structural {} must be examined bytes, not the 2 GiB table",
        facts.structural_bytes
    );
}

/// fix3 nit: a PE file keeps the legacy refusal text through the
/// 64-byte gate, byte-exact with the full parser.
#[test]
fn pe_file_keeps_the_legacy_not_an_elf_refusal() {
    use scopekit_elf::table_bounds_from_header;
    let mut header = [0u8; 64];
    header[0..2].copy_from_slice(b"MZ");
    header[60..64].copy_from_slice(&128u32.to_le_bytes());
    let error = table_bounds_from_header(&header, None).unwrap_err();
    assert_eq!(error, "not an ELF object (Pe)");
}
#[test]
fn snapshot_read_capped_growth_during_read_declines() {
    // The launch TOCTOU shape, deterministic: the file is small at
    // open and 50 GiB inside the first read call. No stat length
    // sizes anything, so the read declines after cap + 1.
    const CAP: u64 = 256 * 1024 * 1024;
    let d = tmp("elf-read-capped-growth");
    let provider = cc_so(&d, "provider", provider_source());
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&provider)
        .unwrap();
    let grown = std::cell::Cell::new(false);
    let max_end = std::cell::Cell::new(0u64);
    let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        if !grown.get() {
            grown.set(true);
            file.set_len(50 * 1024 * 1024 * 1024).unwrap();
        }
        max_end.set(max_end.get().max(offset + bytes.len() as u64));
        file.read_at(bytes, offset)
    };
    assert!(
        ElfSnapshot::read_capped_with_reader(&file, &mut reader, CAP)
            .unwrap()
            .is_none(),
        "mid-read growth past the cap declines"
    );
    assert!(grown.get(), "the growth landed inside the read");
    assert_eq!(
        max_end.get(),
        CAP + 1,
        "growth never sizes the read: {}",
        max_end.get()
    );
}
