//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pairings of the staged reader with its synchronous twin, and hash
//! reads that never touch the table the loader did not choose.
use super::fixture::open;
use super::{Fault, Goal, ProofMeter, Site, Stop};
use crate::ranged::request_fixture::{Model, SECTIONS, WANTED};

/// The synchronous reader's verdict on one image, as typed records:
/// the ranged fetch of the name table, whether the raw-scan fast path
/// may decide it, and the contiguous parse the fast path declines into.
#[derive(Debug, PartialEq, Eq)]
struct Synchronous {
    name_table: crate::ranged::RangedTable,
    fast_path: bool,
    contiguous_ok: bool,
}

fn synchronous(data: &[u8]) -> Synchronous {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "p11scope-names-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, data).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let ranged = crate::ranged::fetch_ranged_elf(&file, |file, bytes, offset| {
        std::os::unix::fs::FileExt::read_at(file, bytes, offset)
    })
    .unwrap();
    Synchronous {
        name_table: ranged.shstrtab_table,
        fast_path: crate::ranged::ranged_complete_for_raw_scan(&ranged),
        contiguous_ok: ProofMeter::tallied(|meter| {
            crate::elf_tables::raw_scan_facts_from_bytes(data, WANTED, meter)
        })
        .0
        .is_ok(),
    }
}

/// Intentional x86 correction (plan activation list): on a corrupt
/// section-name table the staged reader refuses the object with the
/// typed name fault, while the synchronous reader accepts four of the
/// corruptions (the name type, an index past the table, an unterminated
/// name: the fast path decides them) and, for a final byte outside the
/// file, declines into a contiguous parse that also accepts. Only the
/// three corruptions that break the contiguous parse itself are refused
/// by both. The table pins every case, so a change on either side shows
/// as a failure here, never as silent drift between the two readers.
#[test]
fn staged_refuses_a_corrupt_name_table_that_the_synchronous_reader_accepts() {
    use crate::ranged::RangedTable::{Complete, Truncated};
    let table = SECTIONS + 5 * 64;
    let section = SECTIONS + 10 * 64;
    let healthy = Model::new(true, false, false);
    // The healthy image is the control: both readers accept it.
    assert_eq!(
        synchronous(&healthy.data),
        Synchronous {
            name_table: Complete,
            fast_path: true,
            contiguous_ok: true
        }
    );
    for goal in [Goal::Raw, Goal::Snapshot] {
        let (mut b, mut r, mut g) = open(healthy.clone(), goal);
        assert!(b.advance(&mut r, &mut g).is_ok(), "{goal:?}");
    }
    let sync = |name_table, fast_path, contiguous_ok| Synchronous {
        name_table,
        fast_path,
        contiguous_ok,
    };
    for (at, width, value, expected) in [
        // e_shstrndx names no section / a section past the table, and the
        // name table's offset leaves the file: the contiguous parse
        // refuses too, so both readers refuse.
        (62, 2, 0u64, sync(Truncated, false, false)),
        (62, 2, 11, sync(Truncated, false, false)),
        (table + 24, 8, u64::MAX, sync(Truncated, false, false)),
        // The name table is not a string table, a name index lies past
        // it, a name lacks its terminator: the synchronous reader
        // accepts, the staged one refuses.
        (table + 4, 4, 1, sync(Complete, true, true)),
        (section, 4, 21, sync(Complete, true, true)),
        (section, 4, 22, sync(Complete, true, true)),
        (table + 32, 8, 20, sync(Complete, true, true)),
        // The final byte lies outside the file: the fast path declines,
        // and the contiguous parse accepts.
        (table + 24, 8, 4076, sync(Truncated, false, true)),
    ] {
        let mut model = healthy.clone();
        model.data[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
        assert_eq!(synchronous(&model.data), expected, "{at} {value}");
        for goal in [Goal::Raw, Goal::Snapshot] {
            let (mut b, mut r, mut g) = open(model.clone(), goal);
            assert_eq!(
                b.advance(&mut r, &mut g).unwrap_err(),
                Stop::Refused(Fault::Name),
                "{goal:?} {at} {value}"
            );
        }
    }
}

/// The loader chose the GNU table (tag and section both present) while
/// the SysV section claims bytes past end of file. The SysV section is
/// not the loader's table, so no range check and no read touch it: the
/// open reads only the GNU bytes and faults on them, never as a range
/// fault of the unchosen table.
#[test]
fn a_chosen_gnu_hash_never_range_checks_a_sysv_section_past_the_end() {
    use object::elf;
    for wide in [false, true] {
        let word = if wide { 8 } else { 4 };
        let sh = if wide { 64 } else { 40 };
        let set_tag_word = |model: &mut Model, i: usize, n: u64| {
            let at = 1200 + i * word;
            model.data[at..at + word].copy_from_slice(&n.to_le_bytes()[..word]);
        };
        let model = Model::new(wide, false, false);
        let (mut reference, mut r, mut g) = open(model.clone(), Goal::Raw);
        reference.advance(&mut r, &mut g).unwrap();
        let mut before_hash = g.ledger.calls;
        assert_eq!(before_hash.pop(), Some((Site::Hash, 1344, 20)));
        let sysv_offset = SECTIONS + 6 * sh + 8 + 2 * word;
        for (offset, size) in [(4077u64, 20u64), (u64::MAX >> (64 - 8 * word), 20)] {
            let (mut b, mut r, mut g) = open(model.clone(), Goal::Raw);
            set_tag_word(&mut r.model, 8, elf::DT_GNU_HASH as u64);
            set_tag_word(&mut r.model, 9, 1800);
            let kind = SECTIONS + 10 * sh + 4;
            r.model.data[kind..kind + 4].copy_from_slice(&elf::SHT_GNU_HASH.to_le_bytes());
            r.model.data[sysv_offset..sysv_offset + word]
                .copy_from_slice(&offset.to_le_bytes()[..word]);
            r.model.data[sysv_offset + word..sysv_offset + 2 * word]
                .copy_from_slice(&size.to_le_bytes()[..word]);
            assert_eq!(
                b.advance(&mut r, &mut g).unwrap_err(),
                Stop::Refused(Fault::Hash),
                "wide {wide} offset {offset}"
            );
            let mut expected = before_hash.clone();
            expected.push((Site::Hash, 1800, 8));
            assert_eq!(g.ledger.calls, expected, "wide {wide} offset {offset}");
        }
    }
}
