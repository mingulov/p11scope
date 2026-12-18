//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Decisions shared by both readers, including the refusal branches
//! which cannot be exercised on an ordinary linker-produced library.
use super::{
    MAX_INTERPRETER_BYTES, Part, RANGED_DYNAMIC_BYTES, RangedElf, RangedTable, Tables, classify,
    elf,
};
use crate::ranged::request_fixture::{Model, SECTIONS};

fn tables(wide: bool) -> Tables {
    let model = Model::new(wide, false, false);
    let bytes = &model.data;
    let header = classify(bytes).unwrap().header(bytes, None).unwrap();
    Tables::new(
        header,
        header.programs(&bytes[64..], 4096).unwrap(),
        header.parse_table(&bytes[SECTIONS..]).unwrap(),
    )
}

fn plan(mut tables: Tables) -> Result<RangedElf, String> {
    while let Some((_, span)) = tables.next()? {
        // Nonempty test spans are small. A malformed claim must be
        // rejected before this point.
        assert!(span.size <= MAX_INTERPRETER_BYTES as u64);
        tables.push(span, vec![0; span.size as usize]);
    }
    tables.finish()
}

#[test]
fn classification_and_table_shapes_refuse_in_their_own_class() {
    for wide in [false, true] {
        let bytes = Model::new(wide, false, false).data;
        let size = if wide { 64 } else { 52 };
        let class = classify(&bytes[..size]).unwrap();
        for n in [0, 4, 15, 16, size - 1] {
            assert_eq!(classify(&bytes[..n]).unwrap_err(), "not an ELF object");
        }
        for (at, value, error) in [
            (0, 0, "not an ELF object"),
            (4, 3, "not a 32- or 64-bit ELF object"),
            (5, 2, "not a little-endian ELF object"),
            (6, 2, "not a current-version ELF object"),
            (
                18,
                if wide { 3 } else { 62 },
                if wide {
                    "not a conventional x86 Linux ELF object (class 64, machine 3)"
                } else {
                    "not a conventional x86 Linux ELF object (class 32, machine 62)"
                },
            ),
        ] {
            let mut bad = bytes.clone();
            bad[at] = value;
            assert_eq!(classify(&bad).unwrap_err(), error);
        }
        for (field, reason) in [
            (size - 10, "program entry size mismatch"),
            (size - 6, "section entry size mismatch"),
        ] {
            for n in [0, 1, bytes[field] + 1] {
                let mut bad = bytes.clone();
                bad[field] = n;
                assert_eq!(class.header(&bad, None).unwrap_err(), reason);
            }
            let mut empty = bytes.clone();
            empty[field] = 0;
            empty[field + 2] = 0;
            if field == size - 6 {
                empty[24 + 2 * class.layout.w_size..24 + 3 * class.layout.w_size].fill(0);
            }
            class.header(&empty, None).unwrap();
        }
        let mut extended = Model::new(wide, true, false).data;
        assert_eq!(
            class.header(&extended, None).unwrap_err(),
            "program entry size mismatch"
        );
        let mut no_sections = extended.clone();
        no_sections[size - 6] = 0;
        let mut zero = vec![0; class.layout.shdr];
        zero[class.layout.o_info] = 3;
        class.header(&no_sections, Some(&zero)).unwrap();
        extended[size - 8..size - 6].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(
            class.header(&extended, None).unwrap_err(),
            "section entry size mismatch"
        );
        let header = class.header(&bytes, None).unwrap();
        assert_eq!(
            header
                .programs(
                    &bytes[64..63 + header.bounds.program_table_bytes as usize],
                    4096
                )
                .unwrap_err(),
            "program table extends past end of file"
        );
        assert_eq!(
            header
                .parse_table(
                    &bytes[SECTIONS..SECTIONS + header.bounds.section_table_bytes as usize - 1]
                )
                .unwrap_err(),
            "section table extends past end of file"
        );
    }
}

#[test]
fn each_program_fails_at_its_own_extent_or_loader_check() {
    let bytes = Model::new(true, false, false).data;
    let header = classify(&bytes).unwrap().header(&bytes, None).unwrap();
    for (at, value, reason) in [
        (16, u64::MAX, "segment virtual-address range overflows u64"),
        (8, u64::MAX, "segment file range overflows u64"),
        (8, 1, "segment file range extends past end of file"),
        (56, 3, "ELF contains more than one PT_INTERP segment"),
        (
            56 + 16,
            1201,
            "the dynamic segment's loader address disagrees with its file range; scattered proof unproven",
        ),
    ] {
        let mut ph = bytes[64..].to_vec();
        ph[at..at + 8].copy_from_slice(&value.to_le_bytes());
        assert_eq!(header.programs(&ph, 4096).unwrap_err(), reason);
    }
    let mut ph = bytes[64..].to_vec();
    ph[4] = 4;
    assert!(
        header
            .programs(&ph, 4096)
            .unwrap()
            .executable_ranges
            .is_empty()
    );
    let mut t = tables(true);
    t.programs.dynamic_range = None;
    t.programs.interp_range = None;
    t.sections.clear();
    let empty = plan(t).unwrap();
    assert_eq!(
        [
            empty.dynsym_table,
            empty.dynstr_table,
            empty.symtab_table,
            empty.symtab_strtab_table,
            empty.shstrtab_table,
            empty.dynamic_table
        ],
        [RangedTable::Absent; 6]
    );
    assert!(empty.interp.is_empty());
}

#[test]
fn stride_links_and_name_index_preserve_all_three_table_states() {
    for wide in [false, true] {
        for (i, prefix) in [(1, "dynamic symbol"), (3, "symbol")] {
            let mut t = tables(wide);
            t.sections[i].entry_size += 1;
            assert_eq!(
                plan(t).unwrap_err(),
                format!("{prefix} entry size mismatch")
            );
            let mut t = tables(wide);
            t.sections[i].link = t.sections.len() as u32;
            assert_eq!(
                plan(t).unwrap_err(),
                format!("{prefix} table links no string table")
            );
            let mut t = tables(wide);
            t.sections[0].size = 55;
            t.sections[i].link = 0;
            t.sections[i].entry_size = 0;
            let result = plan(t).unwrap();
            let (kind, bytes) = if i == 1 {
                (result.dynstr_table, result.dynstr)
            } else {
                (result.symtab_strtab_table, result.symtab_strtab)
            };
            assert_eq!((kind, bytes.len()), (RangedTable::Complete, 0));
        }
    }
    for (index, link, kind, offset, state) in [
        (0, 5, 3, 100, RangedTable::Truncated),
        (11, 5, 3, 100, RangedTable::Truncated),
        (65535, 0, 3, 100, RangedTable::Truncated),
        (65535, 11, 3, 100, RangedTable::Truncated),
        (65535, 5, 3, 100, RangedTable::Complete),
        (5, 5, elf::SHT_NOBITS, 100, RangedTable::Absent),
        (5, 5, 3, u64::MAX, RangedTable::Truncated),
    ] {
        let mut t = tables(true);
        t.header.shstrndx = index;
        t.sections[0].link = link;
        t.sections[5].section_type = kind;
        t.sections[5].offset = offset;
        assert_eq!(plan(t).unwrap().shstrtab_table, state);
    }
}

#[test]
fn caps_select_their_own_part_and_only_represented_bytes_can_finish() {
    let max = MAX_INTERPRETER_BYTES as u64;
    for n in [0, 1, max, max + 1] {
        let mut t = tables(true);
        t.programs.interp_range = Some((1, n));
        if n == 0 || n > max {
            assert_eq!(
                plan(t).unwrap_err(),
                format!("PT_INTERP length {n} is outside 1..={max}")
            );
        } else {
            assert_eq!(plan(t).unwrap().interp.len(), n as usize);
        }
    }
    use Part::{Dynamic, Dynstr, Dynsym, Interpreter, Strings, Symtab};
    for cut in [Dynsym, Dynstr, Symtab, Strings, Dynamic] {
        let mut t = tables(false);
        while let Some((part, span)) = t.next().unwrap() {
            let expected = match part {
                Dynamic => 1024 * 1024,
                Interpreter => 12,
                _ => 64 * 1024 * 1024,
            };
            assert_eq!(span.cap, expected);
            t.push(span, vec![0; span.size as usize - usize::from(part == cut)]);
        }
        assert_eq!(
            t.finish().unwrap_err(),
            if cut == Dynamic {
                "dynamic segment extends past end of file"
            } else {
                "symbol table extends past end of file"
            }
        );
    }
    let mut t = tables(false);
    t.programs.dynamic_range = Some((22, RANGED_DYNAMIC_BYTES + 1));
    while let Some((part, span)) = t.next().unwrap() {
        t.push(
            span,
            vec![
                0;
                if part == Dynamic {
                    0
                } else {
                    span.size as usize
                }
            ],
        );
    }
    assert_eq!(t.finish().unwrap().dynamic_table, RangedTable::Truncated);
    assert_eq!(tables(false).finish().unwrap_err(), "incomplete ELF tables");
}
