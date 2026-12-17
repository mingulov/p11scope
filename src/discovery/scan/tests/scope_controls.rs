//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Negative controls must still discriminate when the scanner can join
//! readable pieces and visit described data in executable mappings.

use super::data_windows::{BASE, Case, DATA, Load, Mode, NAME, each_break};
use super::{BracketFixture, CaptureWorkBudget};
use std::cell::RefCell;
use std::ops::Range;
use std::os::unix::fs::FileExt as _;

thread_local! {
    static READS: RefCell<Option<Vec<Range<u64>>>> = const { RefCell::new(None) };
}

/// Observe requests before the scripted reader can shorten or reject them.
/// Scope the trace to this test, leaving the other bracket fixtures alone.
pub(super) fn note_read(start: u64, len: usize) {
    READS.with_borrow_mut(|reads| {
        if let Some(reads) = reads {
            reads.push(start..start.checked_add(len as u64).unwrap());
        }
    });
}

fn union(mut reads: Vec<Range<u64>>) -> Vec<Range<u64>> {
    reads.sort_by_key(|r| r.start);
    let mut spans: Vec<Range<u64>> = Vec::new();
    for read in reads {
        if let Some(last) = spans.last_mut()
            && last.end >= read.start
        {
            last.end = last.end.max(read.end);
        } else {
            spans.push(read);
        }
    }
    spans
}

#[derive(Debug, PartialEq, Eq)]
struct Seen {
    spans: Vec<Range<u64>>,
    tables: Vec<u64>,
    // Flags distinguish the two interfaces. Resolve the actual link before
    // sorting so a crossed link or two links to table zero cannot pass.
    interfaces: Vec<(u64, u64)>,
}

fn observe(f: &mut BracketFixture) -> Seen {
    assert!(READS.replace(Some(Vec::new())).is_none());
    let result = f.run(&mut CaptureWorkBudget::default());
    let spans = union(READS.take().unwrap());
    let outcome = result.unwrap();
    let [m] = outcome.modules() else {
        panic!("{:?}", outcome.skipped())
    };
    assert!(m.table_decode_attempted && m.tables_scan_finished && !m.tables_decode_stopped);
    assert!(outcome.skipped().is_empty(), "{:?}", outcome.skipped());
    let mut tables = Vec::new();
    for t in &m.tables {
        assert_eq!((t.version, t.walk, t.entries.len()), ((2, 40), "full", 68));
        assert_eq!(t.file_offset, Some(t.address - BASE));
        assert!(t.null_entries.is_empty() && t.unpinned.is_empty());
        for (i, entry) in t.entries.iter().enumerate() {
            assert_eq!(crate::kinds::function_id(entry.name), Some(i as u32));
            assert_eq!(
                (entry.object, entry.file_offset),
                (m.key, 0x800 + i as u64 * 4)
            );
        }
        tables.push(t.address);
    }
    let mut interfaces = Vec::new();
    for (index, interface) in m.interfaces.iter().enumerate() {
        assert_eq!(interface.index, index);
        assert_eq!(interface.name_class, "exact_standard");
        assert_eq!(
            interface.name_private.as_deref(),
            Some(b"PKCS 11".as_slice())
        );
        interfaces.push((interface.flags, tables[interface.table.unwrap()]));
    }
    tables.sort_unstable();
    interfaces.sort_unstable();
    Seen {
        spans,
        tables,
        interfaces,
    }
}

// One more relocated table and triple. The real table and name live
// elsewhere. The exact same encoder also runs in ordinary readable data.
fn plant(case: Case, f: &BracketFixture, table: u64) -> Range<u64> {
    let width = case.width;
    let triple = table + (69 * width) as u64;
    let mut bytes = vec![0; 72 * width];
    bytes[..2].copy_from_slice(&[2, 40]);
    for (i, word) in (0..68)
        .map(|i| BASE + 0x800 + i * 4)
        .chain([NAME, table, 1])
        .enumerate()
    {
        let start = (i + 1) * width;
        bytes[start..start + width].copy_from_slice(&word.to_le_bytes()[..width]);
    }
    // Static version, relocated words only in the scripted byte file.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&f.path)
        .unwrap()
        .write_all_at(&bytes[..2], table - BASE)
        .unwrap();
    f.mem.write_all_at(&bytes, table).unwrap();
    table..triple + (3 * width) as u64
}

// Grant precisely one data section. The code decoy ends at the end of
// .text, so only its own bytes leave the code section. For fill the
// existing sections stay unchanged. No permissions or pointers move.
fn describe(f: &BracketFixture, width: usize, span: Range<u64>) {
    let (size, count) = if width == 8 { (64, 60) } else { (40, 48) };
    let mut elf = std::fs::read(&f.path).unwrap();
    let mut put = |at: usize, n: usize, value: u64| {
        elf[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
    };
    let start = span.start - BASE;
    if span.end == DATA {
        put(0x200 + size + 8 + 3 * width, width, start - 0x800);
    }
    put(count, 2, 5);
    let at = 0x200 + 4 * size;
    put(at, 4, 7); // .data
    put(at + 4, 4, 1); // SHT_PROGBITS
    put(at + 8, width, 2); // SHF_ALLOC
    put(at + 8 + width, width, start);
    put(at + 8 + 2 * width, width, start);
    put(at + 8 + 3 * width, width, span.end - span.start);
    std::fs::write(&f.path, &elf).unwrap();
    f.mem.write_all_at(&elf[..0x400], BASE).unwrap();
}

#[test]
fn code_and_fill_never_supply_records() {
    let mut positives = Vec::new();
    let mut expected = Vec::new();
    for width in [8, 4] {
        for load in [Load::Ordinary, Load::Packed] {
            let case = Case::new(width, load, Mode::Read);
            let data = DATA..DATA + 0x4000;
            let with_extra = |at, spans| Seen {
                spans,
                tables: vec![at, case.table],
                interfaces: vec![(0, case.table), (1, at)],
            };
            let mut plain = case.fixture();
            let at = DATA + 0x100;
            plant(case, &plain, at);
            assert_eq!(observe(&mut plain), with_extra(at, vec![data.clone()]));
            for at in [BASE + 0x400, DATA - (72 * width) as u64] {
                let mut f = case.fixture();
                let span = plant(case, &f, at);
                let before = observe(&mut f);
                assert_eq!(
                    before,
                    Seen {
                        spans: vec![data.clone()],
                        tables: vec![case.table],
                        interfaces: vec![(0, case.table)],
                    },
                    "{load:?} {width} {span:?}"
                );
                describe(&f, width, span.clone());
                f.maps_reads = 0;
                positives.push(observe(&mut f));
                // A code tail touches the data. A fill island is
                // disjoint. Derive this independently of trace merging.
                let approved = if span.end == DATA {
                    std::iter::once(at..data.end).collect()
                } else {
                    vec![span, data.clone()]
                };
                expected.push(with_extra(at, approved));
            }
        }
    }
    assert_eq!(positives.len(), 8);
    assert_eq!(positives, expected);
}

#[test]
fn every_break_has_a_readable_twin() {
    let mut pairs = 0;
    let mut failures = Vec::new();
    each_break(|case, barrier, f, readable| {
        let outcome = f.run(&mut CaptureWorkBudget::default()).unwrap();
        let [m] = outcome.modules() else {
            panic!("{case:?}: {:?}", outcome.skipped())
        };
        assert!(m.table_decode_attempted);
        assert!(m.interfaces.is_empty(), "{case:?} {barrier:?}");
        if case.mode == Mode::Interface {
            let [table] = m.tables.as_slice() else {
                panic!("{case:?} {barrier:?}")
            };
            assert_eq!(
                (table.address, table.walk, table.entries.len()),
                (case.table, "full", 68)
            );
        } else {
            assert_eq!(case.mode, Mode::Table);
            assert!(m.tables.is_empty(), "{case:?} {barrier:?}");
        }

        // Reuse the same provider file and all its scripted bytes. Restore
        // just the broken mapping and start a fresh two-read bracket.
        assert_ne!(f.maps_a, readable);
        f.maps_a = readable;
        f.maps_b.clone_from(&f.maps_a);
        f.maps_reads = 0;
        if let Err(miss) = case.check_fixture(f) {
            failures.push((case, barrier, miss));
        }
        pairs += 1;
    });
    assert_eq!(pairs, 32);
    assert!(
        failures.is_empty(),
        "{} readable twins failed: {failures:?}",
        failures.len()
    );
}
