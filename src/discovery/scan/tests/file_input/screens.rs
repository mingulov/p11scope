//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Cross-check both file readers, including the name-window path.
use super::super::ElfExportFactsFixture;
use super::{CaptureWorkBudget, File, provider};
use crate::discovery::scan::{
    IO_CEILING_REASON, PER_OBJECT_ALLOWANCE_REASON, ScanLimits, WORK_CEILING_REASON, WindowId,
    file_input::{FileInput, Ledger, Purpose, Ready, Screening},
    raw_anchor_overlaps_metadata, standard_function_names,
};
use crate::process::metered_io::{
    NativeOp::{Fstat, Pread},
    syscall_test as calls,
};
use p11scope_manifest::elf::{
    ProofMeter,
    file_build::{Fault, Site, Stop},
    read_raw_scan_facts_bounded,
};
use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;
use std::path::Path;

fn little(data: &[u8], at: usize) -> usize {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap()) as usize
}

// Move only the file's string table. The on-disk prefix is small.
fn name_tail(path: &Path) -> (u64, u64) {
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(bytes[4], 2);
    let at = little(&bytes, 40) + 64 * usize::from(u16::from_le_bytes([bytes[62], bytes[63]]));
    let old = little(&bytes, at + 24);
    let n = little(&bytes, at + 32);
    let prefix = bytes.len() as u64;
    let offset = prefix + 512;
    let length = 64 * 1024 * 1024 + 1u64;
    let file = OpenOptions::new().write(true).open(path).unwrap();
    file.write_all_at(&offset.to_le_bytes(), at as u64 + 24)
        .unwrap();
    file.write_all_at(&length.to_le_bytes(), at as u64 + 32)
        .unwrap();
    file.write_all_at(&bytes[old..old + n], offset).unwrap();
    file.set_len(offset + length).unwrap();
    (prefix, offset)
}

fn begin(path: &Path, b: &mut CaptureWorkBudget, prefix: u64, purpose: Purpose) -> FileInput {
    FileInput::with_retention(File::open(path).unwrap(), b, purpose, &|| true, prefix).unwrap()
}

fn screen(reader: &mut FileInput, b: &mut CaptureWorkBudget) -> Box<Screening> {
    let Ready::Screen(facts) = reader.advance(b, &|| true).unwrap() else {
        panic!()
    };
    facts
}

fn once(path: &Path, prefix: u64, purpose: Purpose) -> (Box<Screening>, Ledger, Vec<calls::Read>) {
    let mut b = CaptureWorkBudget::default();
    let before = calls::count();
    calls::trace_reads();
    let mut reader = begin(path, &mut b, prefix, purpose);
    let facts = screen(&mut reader, &mut b);
    let ledger = reader.ledger();
    let calls = calls::take_reads();
    let mut ops = vec![Fstat];
    ops.extend(std::iter::repeat_n(Pread, calls.len()));
    ops.push(Fstat);
    assert_eq!(calls::since(before), ops);
    assert_eq!(ledger.attempts, ops.len() as u64);
    assert_eq!(
        calls
            .iter()
            .map(|(_, n, moved)| {
                assert_eq!(*moved, Some(*n));
                *n as u64
            })
            .sum::<u64>(),
        ledger.moved
    );
    assert_eq!(ledger.moved, b.attempted_io_bytes());
    assert_eq!(ledger.logical.units(), ledger.paid);
    assert_eq!(ledger.attempts + ledger.paid, b.work_units_count());
    assert!(ledger.logical.entries > 0 && ledger.logical.table_bytes > 0);
    (facts, ledger, calls)
}

pub(super) fn anchored() {
    let (f, module, _) = provider();
    let [table] = module.tables.as_slice() else {
        panic!()
    };
    assert_eq!((table.walk, table.entries.len()), ("full", 68));
    assert_eq!(table.file_offset, Some(0x1ff8));
    assert_eq!(table.entries[0].file_offset, 0x800);
    let (prefix, offset) = name_tail(&f.path);
    let (clear, _, _) = once(&f.path, prefix, Purpose::Raw);
    assert!(!raw_anchor_overlaps_metadata(
        &clear.screen().facts.excluded_anchor_ranges,
        0x2000,
        8
    ));
    let writer = OpenOptions::new().write(true).open(&f.path).unwrap();
    for name in [b".got\0".as_slice(), b".got.plt\0"] {
        writer.write_all_at(name, offset + 7).unwrap();
        let (facts, ledger, trace) = once(&f.path, prefix, Purpose::Raw);
        assert!(raw_anchor_overlaps_metadata(
            &facts.screen().facts.excluded_anchor_ranges,
            0x2000,
            8
        ));
        assert_eq!(
            &trace[trace.len() - 2..],
            &[(offset + 1, 9, Some(9)), (offset + 7, 9, Some(9))]
        );
        let last = trace.len() - 1;
        for fail in [last - 1, last] {
            let mut b = CaptureWorkBudget::default();
            let mut r = begin(&f.path, &mut b, prefix, Purpose::Raw);
            calls::trace_reads();
            calls::fail_nth(Pread, fail as u32, libc::EIO);
            let stop = r.advance(&mut b, &|| true).unwrap_err();
            assert_eq!(stop, Stop::Refused(Fault::Read(Site::Name)));
            let reads = calls::take_reads();
            assert_eq!(&reads[..fail], &trace[..fail]);
            assert_eq!(&reads[fail..], &[(trace[fail].0, 9, None)]);
            assert_eq!(
                b.attempted_io_bytes(),
                ledger.moved - 9 * (trace.len() - fail) as u64
            );
            assert_eq!(b.file_reservations.bytes(), 0);
            let next = begin(&f.path, &mut b, prefix, Purpose::Raw);
            assert_eq!(next.ledger().attempts, 1);
        }
        let mut b = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: ledger.moved - 1,
            total_bytes: ledger.moved,
        });
        let mut r = begin(&f.path, &mut b, prefix, Purpose::Raw);
        calls::trace_reads();
        assert_eq!(
            r.advance(&mut b, &|| true).unwrap_err(),
            Stop::Refused(Fault::Denied(PER_OBJECT_ALLOWANCE_REASON))
        );
        assert_eq!(calls::take_reads().last(), Some(&(offset + 7, 8, Some(8))));
        assert_eq!(
            (b.remaining_window_io().unwrap(), b.stopped_now()),
            (1, None)
        );
    }
}

fn clipped(trace: &[calls::Read], window: usize) -> Vec<calls::Read> {
    let mut out = Vec::new();
    let mut credit = window;
    for &(mut at, mut len, _) in trace {
        while len > 0 {
            if credit == 0 {
                credit = window;
            }
            let n = credit.min(len);
            out.push((at, n, Some(n)));
            len -= n;
            credit -= n;
            at += n as u64;
        }
    }
    out
}

pub(super) fn cut_fallback() {
    let f = ElfExportFactsFixture::new_provider();
    let (normal, once_paid, _) = once(&f.path, u64::MAX, Purpose::Raw);
    assert!(once_paid.logical.hash.steps > 0 && once_paid.logical.hash.bytes > 0);
    let (prefix, offset) = name_tail(&f.path);
    let (expected, ledger, trace) = once(&f.path, prefix, Purpose::Raw);
    let facts = &expected.screen().facts;
    assert!(!facts.exports.is_empty());
    assert_eq!(facts.exports, normal.screen().facts.exports);
    assert_eq!(
        facts.excluded_anchor_ranges,
        normal.screen().facts.excluded_anchor_ranges
    );
    assert!(ledger.logical.hash.steps > once_paid.logical.hash.steps);
    assert!(ledger.logical.hash.bytes >= once_paid.logical.hash.bytes);
    assert_eq!(trace.iter().filter(|(at, _, _)| *at == 0).count(), 2);
    let pos = trace
        .iter()
        .position(|(at, n, _)| *at == 0 && *n == prefix as usize)
        .unwrap();
    let names = &trace[pos + 1..];
    assert!(names.len() > 2 && names.iter().all(|(at, n, _)| *at >= offset && *n == 9));
    let before = trace[..pos].iter().map(|(_, n, _)| *n).sum::<usize>();
    for window in [
        57,
        before,
        before + prefix as usize - 1,
        before + prefix as usize + 4,
    ] {
        let mut b = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: ledger.moved,
            total_bytes: window as u64,
        });
        let mut r = begin(&f.path, &mut b, prefix, Purpose::Raw);
        calls::trace_reads();
        let turns = ledger.moved.div_ceil(window as u64);
        for part in 1..turns {
            assert_eq!(
                r.advance(&mut b, &|| true).unwrap_err(),
                Stop::Yield(IO_CEILING_REASON)
            );
            assert_eq!(r.ledger().moved, part * window as u64);
            assert_eq!(b.file_reservations.bytes(), r.retained_bytes() as u64);
            if part == 1 && window == before {
                assert_eq!(r.ledger().logical.hash, once_paid.logical.hash);
            }
            b.pass_owner().end_pass();
        }
        let result = screen(&mut r, &mut b);
        assert_eq!(result.screen().facts, *facts);
        assert_eq!(calls::take_reads(), clipped(&trace, window));
        assert_eq!(r.ledger().logical, ledger.logical);
        assert_eq!(r.ledger().paid, ledger.paid);
        assert_eq!(b.attempted_io_bytes(), ledger.moved);
        drop(result);
        assert_eq!(b.file_reservations.bytes(), 0);
    }
    let mut b = CaptureWorkBudget::default();
    let mut r = begin(&f.path, &mut b, prefix, Purpose::Raw);
    calls::fail_nth(Pread, pos as u32, libc::EIO);
    assert_eq!(
        r.advance(&mut b, &|| true).unwrap_err(),
        Stop::Refused(Fault::Read(Site::Fallback))
    );
    assert_eq!(r.ledger().logical.hash, once_paid.logical.hash);
    assert_eq!(r.ledger().moved, before as u64);
}

#[test]
fn raw_and_snapshot_match_the_independent_file_contract() {
    let f = ElfExportFactsFixture::new_provider();
    let file = File::open(&f.path).unwrap();
    for purpose in [Purpose::Raw, Purpose::Snapshot, Purpose::Metadata] {
        let names = if purpose == Purpose::Metadata {
            Vec::new()
        } else {
            standard_function_names()
        };
        let (legacy, meter) =
            ProofMeter::tallied(|m| read_raw_scan_facts_bounded(&file, &names, u64::MAX, m));
        let old = legacy.unwrap();
        let (result, ledger, trace) = once(&f.path, u64::MAX, purpose);
        let facts = &result.screen().facts;
        assert_eq!(facts.abi, old.abi);
        assert_eq!(facts.exports, old.exports);
        assert_eq!(facts.definition_exports, old.definition_exports);
        assert_eq!(facts.getter_present, old.getter_present);
        assert_eq!(facts.witness_fault, old.witness_fault);
        assert_eq!(facts.excluded_anchor_ranges, old.excluded_anchor_ranges);
        assert_eq!(
            result.screen().snapshot.is_some(),
            purpose == Purpose::Snapshot
        );
        if purpose == Purpose::Snapshot {
            assert_eq!(
                trace,
                [(
                    0,
                    file.metadata().unwrap().len() as usize,
                    Some(ledger.moved as usize)
                )]
            );
        } else {
            assert_eq!(trace[0], (0, 64, Some(64)));
            assert!(trace.len() > 3);
            if purpose == Purpose::Metadata {
                assert!(facts.exports.is_empty());
                assert_eq!(ledger.logical.hash, Default::default());
            } else {
                assert_eq!(ledger.logical.hash, meter);
                assert_eq!(facts.work_units, old.work_units);
            }
        }
        let bounds = p11scope_manifest::elf::read_table_bounds(&file).0.unwrap();
        assert_eq!(ledger.logical.table_bytes, bounds.table_bytes());
        assert_eq!(ledger.logical.entries, bounds.table_entries());
    }
}

#[test]
fn work_only_cuts_pay_the_debt_and_the_last_stamp() {
    let f = ElfExportFactsFixture::new_provider();
    for purpose in [Purpose::Raw, Purpose::Snapshot, Purpose::Pin] {
        let mut b = CaptureWorkBudget::default();
        let mut r = begin(&f.path, &mut b, u64::MAX, purpose);
        let reference = r.advance(&mut b, &|| true).unwrap();
        let ledger = r.ledger();
        let mut b = CaptureWorkBudget::for_inventory(super::super::inventory_limits(
            100_000,
            ledger.paid + ledger.attempts,
            1,
            1,
            1,
            1,
        ));
        let mut reader = None;
        let mut total = 0;
        for i in 1..=ledger.paid + ledger.attempts {
            let win = b
                .begin_window_with_limits(
                    WindowId::new(i),
                    crate::discovery::scan::InventoryWindowLimits::new(100_000, 3, 1, 1, 1)
                        .unwrap(),
                    u64::MAX,
                )
                .unwrap();
            let scan = b.checkpoint(win.clone()).unwrap();
            let r = reader.get_or_insert_with(|| begin(&f.path, &mut b, u64::MAX, purpose));
            let result = r.advance(&mut b, &|| true);
            b.finish_scan(scan).unwrap();
            let receipt = b.finish_window(win).unwrap();
            total += receipt.work_units();
            assert_eq!(total, r.ledger().attempts + r.ledger().paid);
            if let Ok(value) = result {
                assert_eq!(receipt.stop_reason(), None);
                assert_eq!(ledger.moved, r.ledger().moved);
                assert_eq!(ledger.paid, r.ledger().paid);
                assert_eq!(ledger.logical, r.ledger().logical);
                match (value, &reference) {
                    (Ready::Screen(a), Ready::Screen(z)) => {
                        assert_eq!(a.screen().facts, z.screen().facts)
                    }
                    (Ready::Pin(a), Ready::Pin(z)) => assert_eq!(a.object(), z.object()),
                    _ => panic!(),
                }
                assert_eq!(b.file_reservations.bytes(), 0);
                break;
            }
            assert_eq!(receipt.stop_reason(), Some(WORK_CEILING_REASON));
            assert_eq!(result.unwrap_err(), Stop::Yield(WORK_CEILING_REASON));
            assert_eq!(receipt.work_units(), 3);
            assert_eq!(b.file_reservations.bytes(), r.retained_bytes() as u64);
            assert!(i < ledger.paid + ledger.attempts);
        }
        let mut b = CaptureWorkBudget::with_work_ceiling(ledger.paid + ledger.attempts - 1);
        let mut r = begin(&f.path, &mut b, u64::MAX, purpose);
        assert_eq!(
            r.advance(&mut b, &|| true).unwrap_err(),
            Stop::Yield(WORK_CEILING_REASON)
        );
        assert_eq!(r.ledger().moved, ledger.moved);
        assert_eq!(r.ledger().paid, ledger.paid);
        assert_eq!(r.ledger().attempts + 1, ledger.attempts);
        assert_eq!(b.file_reservations.bytes(), r.retained_bytes() as u64);
        b.pass_owner().end_pass();
        let n = calls::count();
        drop(r.advance(&mut b, &|| true).unwrap());
        assert_eq!(calls::since(n), [Fstat]);
        assert_eq!(r.ledger(), ledger);
        assert_eq!(b.file_reservations.bytes(), 0);
    }
}

#[test]
fn staged_input_has_one_native_owner_and_no_reader_shortcuts() {
    use super::super::{PROOF_FORBIDDEN, code_only};
    let mut trace = Vec::new();
    for (path, metadata, data) in [
        ("src/discovery/scan/cache/file_input.rs", 0, 0),
        ("src/discovery/scan/cache/file_input/grant.rs", 1, 1),
        (
            "src/discovery/scan/cache/file_input/retained_charge.rs",
            0,
            0,
        ),
        ("src/discovery/handle_table/pending/input.rs", 0, 0),
        ("crates/manifest/src/elf/file_build.rs", 0, 0),
        ("crates/manifest/src/elf/file_build/parse.rs", 0, 0),
        ("crates/manifest/src/elf/file_build/names.rs", 0, 0),
        ("crates/manifest/src/elf/file_build/retained.rs", 0, 0),
        ("crates/manifest/src/ranged/requests.rs", 0, 0),
    ] {
        let source = code_only(crate::test_support::split_sources::production(path));
        let code: String = source.split_whitespace().collect();
        let forbidden = [
            "FileExt",
            "File::open(",
            "OpenOptions",
            "libc::pread",
            "libc::read(",
            "libc::fstat",
            ".metadata(",
            ".read_at(",
            ".read(",
            "read_exact",
            "read_to_end",
            "try_clone(",
            "eof_at(",
            "read_table_bounds(",
            "read_raw_scan_facts_bounded",
            "hash_resume",
            "read_hash_chunk_with_resume",
            "inspect_file(",
            "inspect_file_with_reader",
            "fetch_ranged_elf",
            "pin_of(",
            "std::io::Read",
            "io::Read::",
        ];
        let violations = forbidden
            .into_iter()
            .chain(PROOF_FORBIDDEN)
            .filter(|token| code.contains(token))
            .collect::<Vec<_>>();
        assert_eq!(
            (
                code.matches("metered_io::fstat(").count(),
                code.matches("metered_io::pread_once(").count(),
                violations
            ),
            (metadata, data, vec![]),
            "{path}"
        );
        trace.push((path, metadata, data));
    }
    assert_eq!(trace.len(), 9);
}
