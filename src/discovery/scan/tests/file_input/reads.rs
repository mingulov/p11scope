//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! File-only fixtures. Observe actual calls below the parser.
use super::super::ElfExportFactsFixture;
use super::{CaptureWorkBudget, File};
use crate::discovery::scan::{
    COLLECTION_STOP_REASON, CollectionWork, IO_CEILING_REASON, MAX_CONSECUTIVE_INTERRUPTED_READS,
    PER_OBJECT_ALLOWANCE_REASON, SCAN_DEADLINE_REASON, ScanLimits, WORK_CEILING_REASON,
    file_input::{FileInput, Purpose, Ready},
    standard_function_names,
};
use crate::process::metered_io::{
    NativeOp::{self, Fstat, Pread},
    syscall_test as calls,
};
use p11scope_manifest::elf::file_build::{Fault, Site, Stop};
use p11scope_manifest::identity::{InspectedObject, inspect_file_with_reader_exporting};
use std::cell::Cell;
use std::fs::OpenOptions;
use std::os::fd::AsFd as _;
use std::os::unix::fs::FileExt;
use std::path::Path;

fn limited(per_object_bytes: u64, total_bytes: u64) -> CaptureWorkBudget {
    CaptureWorkBudget::new(ScanLimits {
        per_object_bytes,
        total_bytes,
    })
}

fn open(path: &Path, b: &mut CaptureWorkBudget, p: Purpose) -> FileInput {
    FileInput::open(File::open(path).unwrap(), b, p, &|| true).unwrap()
}

fn inspect(file: &File) -> InspectedObject {
    inspect_file_with_reader_exporting(file, FileExt::read_at, &standard_function_names()).unwrap()
}

fn trace() -> u64 {
    calls::trace_reads();
    calls::count()
}

fn step(reader: &mut FileInput, b: &mut CaptureWorkBudget) -> Result<Ready, Stop> {
    reader.advance(b, &|| true)
}

fn refused(f: Fault) -> Stop {
    Stop::Refused(f)
}

fn size(p: &Path) -> u64 {
    std::fs::metadata(p).unwrap().len()
}

fn held(b: &CaptureWorkBudget) -> u64 {
    b.file_reservations.bytes()
}

fn check_counts(reader: &FileInput, b: &CaptureWorkBudget, baseline: u64, sequence: &[NativeOp]) {
    assert_eq!(calls::since(baseline), sequence);
    let ledger = reader.ledger();
    assert_eq!(ledger.attempts, sequence.len() as u64);
    assert_eq!(b.attempted_io_bytes(), ledger.moved);
    assert_eq!(b.work_units_count(), ledger.attempts + ledger.paid);
    assert_eq!(ledger.logical.units(), ledger.paid);
}

pub(super) fn one_byte() {
    for purpose in [
        Purpose::Raw,
        Purpose::Snapshot,
        Purpose::Metadata,
        Purpose::Pin,
    ] {
        let mut b = limited(1, 1);
        let baseline = trace();
        let mut r = open(Path::new("/bin/sh"), &mut b, purpose);
        assert_eq!(
            step(&mut r, &mut b).unwrap_err(),
            Stop::Yield(IO_CEILING_REASON)
        );
        assert_eq!(
            (calls::since(baseline), b.attempted_io_bytes()),
            (vec![Fstat, Pread], 1)
        );
        assert_eq!(calls::take_reads(), [(0, 1, Some(1))]);
        assert_eq!(r.ledger().moved, 1);
        assert_eq!(b.stopped_reason(), Some(IO_CEILING_REASON));
        check_counts(&r, &b, baseline, &[Fstat, Pread]);
        assert_eq!(held(&b), r.retained_bytes() as u64);
        b.pass_owner().end_pass();
        let next = trace();
        let stop = step(&mut r, &mut b).unwrap_err();
        if purpose == Purpose::Pin {
            assert_eq!(stop, Stop::Yield(IO_CEILING_REASON));
            assert_eq!(calls::take_reads(), [(1, 1, Some(1))]);
            assert_eq!(calls::since(next), [Fstat, Pread]);
        } else {
            assert_eq!(stop, refused(Fault::Denied(PER_OBJECT_ALLOWANCE_REASON)));
            assert_eq!(b.stopped_now(), None);
            assert!(calls::take_reads().is_empty());
            assert_eq!(calls::since(next), [Fstat]);
            assert_eq!(held(&b), 0);
            let mut next = open(Path::new("/bin/sh"), &mut b, purpose);
            assert_eq!(
                step(&mut next, &mut b).unwrap_err(),
                Stop::Yield(IO_CEILING_REASON)
            );
            assert_eq!(next.ledger().moved, 1);
        }
        drop(r);
        assert_eq!(held(&b), 0);
    }
}

pub(super) fn interruptions() {
    let path = Path::new("/bin/sh");
    for (purpose, site) in [
        (Purpose::Raw, Site::Header),
        (Purpose::Snapshot, Site::Snapshot),
        (Purpose::Pin, Site::Digest),
    ] {
        for count in [
            2,
            MAX_CONSECUTIVE_INTERRUPTED_READS,
            MAX_CONSECUTIVE_INTERRUPTED_READS + 1,
        ] {
            let mut b = limited(13, 13);
            let baseline = trace();
            let mut r = open(path, &mut b, purpose);
            calls::short_success(7);
            let left = Cell::new(count);
            let current = || {
                let done = calls::count() - baseline - 1;
                if done < u64::from(count) {
                    calls::fail_nth(Pread, 0, libc::EINTR);
                    left.set(count - 1 - done as u32);
                }
                true
            };
            let stop = r.advance(&mut b, &current).unwrap_err();
            calls::disarm();
            assert_eq!(left.get(), 0);
            let mut reads = vec![(0, 13, None); count as usize];
            let mut sequence = vec![Fstat];
            sequence.extend(std::iter::repeat_n(Pread, count as usize));
            if count > MAX_CONSECUTIVE_INTERRUPTED_READS {
                assert_eq!(stop, refused(Fault::Interrupted(site)));
                sequence.push(Fstat);
            } else {
                assert_eq!(stop, Stop::Yield(IO_CEILING_REASON));
                reads.extend([(0, 13, Some(7)), (7, 6, Some(6))]);
                sequence.extend([Pread, Pread]);
            }
            assert_eq!(calls::take_reads(), reads);
            check_counts(&r, &b, baseline, &sequence);
            drop(r);
            let mut b = limited(13, 13);
            let baseline = trace();
            let mut r = open(path, &mut b, purpose);
            calls::short_success(5);
            calls::fail_nth(Pread, 1, libc::EIO);
            assert_eq!(
                step(&mut r, &mut b).unwrap_err(),
                refused(Fault::Read(site))
            );
            assert_eq!(calls::take_reads(), [(0, 13, Some(5)), (5, 8, None)]);
            assert_eq!(r.ledger().moved, 5);
            check_counts(&r, &b, baseline, &[Fstat, Pread, Pread, Fstat]);
            assert_eq!(step(&mut r, &mut b).unwrap_err(), refused(Fault::LostInput));
            assert_eq!(held(&b), 0);
        }
    }
    for n in [
        2,
        MAX_CONSECUTIVE_INTERRUPTED_READS,
        MAX_CONSECUTIVE_INTERRUPTED_READS + 1,
    ] {
        let mut b = CaptureWorkBudget::default();
        let baseline = calls::count();
        let result = FileInput::open(File::open(path).unwrap(), &mut b, Purpose::Raw, &|| {
            if calls::count() - baseline < u64::from(n) {
                calls::fail_nth(Fstat, 0, libc::EINTR);
            }
            true
        });
        calls::disarm();
        let expected = if n > MAX_CONSECUTIVE_INTERRUPTED_READS {
            assert_eq!(result.unwrap_err(), refused(Fault::Stamp));
            n
        } else {
            assert_eq!(result.unwrap().ledger().attempts, u64::from(n) + 1);
            n + 1
        };
        assert_eq!(calls::since(baseline), vec![Fstat; expected as usize]);
        assert_eq!(b.work_units_count(), u64::from(expected));
    }
}

pub(super) fn denials() {
    let path = Path::new("/bin/sh");
    for (case, expected) in [
        (0, Fault::Cancelled),
        (1, Fault::Denied(WORK_CEILING_REASON)),
        (2, Fault::Denied(SCAN_DEADLINE_REASON)),
        (3, Fault::Denied(COLLECTION_STOP_REASON)),
        (4, Fault::LostInput),
    ] {
        let mut b = CaptureWorkBudget::default();
        match case {
            1 => b.set_work_ceiling_for_test(0),
            2 => b.set_deadline(Some(0)),
            3 => b.set_collection_work(CollectionWork::new(|_| false)),
            4 => {
                b = CaptureWorkBudget::for_inventory(super::super::inventory_limits(
                    100, 100, 1, 1, 1, 1,
                ))
            }
            _ => {}
        }
        let baseline = calls::count();
        assert_eq!(
            FileInput::open(File::open(path).unwrap(), &mut b, Purpose::Pin, &|| case
                != 0)
            .unwrap_err(),
            refused(expected)
        );
        assert!(calls::since(baseline).is_empty());
    }
    for (mut b, stop) in [
        (limited(32, 0), Fault::Denied(IO_CEILING_REASON)),
        (limited(0, 32), Fault::Denied(PER_OBJECT_ALLOWANCE_REASON)),
        (
            CaptureWorkBudget::with_work_ceiling(1),
            Fault::Denied(WORK_CEILING_REASON),
        ),
    ] {
        let baseline = calls::count();
        let mut r = open(path, &mut b, Purpose::Raw);
        assert_eq!(step(&mut r, &mut b).unwrap_err(), refused(stop));
        check_counts(&r, &b, baseline, &[Fstat]);
    }
    let mut b = CaptureWorkBudget::default();
    let mut r = open(path, &mut b, Purpose::Snapshot);
    let baseline = calls::count();
    let state = Cell::new(0);
    let current = || {
        state.set(state.get() + 1);
        state.get() == 1
    };
    assert_eq!(
        r.advance(&mut b, &current).unwrap_err(),
        refused(Fault::Cancelled)
    );
    assert!(calls::since(baseline).is_empty());
}

pub(super) fn stable_eof() {
    for purpose in [Purpose::Pin, Purpose::Snapshot] {
        for case in 0..9 {
            let f = ElfExportFactsFixture::new_provider();
            let len = size(&f.path);
            let writer = OpenOptions::new().write(true).open(&f.path).unwrap();
            let limit = if case == 1 { len - 1 } else { len };
            if case == 7 {
                writer.set_len(0).unwrap();
            }
            let mut b = limited(limit, limit);
            let before = trace();
            if case == 7 {
                assert_eq!(
                    FileInput::open(File::open(&f.path).unwrap(), &mut b, purpose, &|| true)
                        .unwrap_err(),
                    refused(Fault::Stamp)
                );
                assert_eq!(calls::since(before), [Fstat]);
                assert!(calls::take_reads().is_empty());
                continue;
            }
            let mut r = open(&f.path, &mut b, purpose);
            assert_eq!(r.stamp().pin, super::pin_of(&writer).unwrap());
            if case == 5 {
                calls::fail_nth(Fstat, 0, libc::EIO);
            }
            if case == 6 {
                calls::short_success(0);
            }
            let changed = Cell::new(false);
            let result = r.advance(&mut b, &|| {
                if matches!(case, 2..=4) && calls::count() - before >= 2 && !changed.replace(true) {
                    writer
                        .set_len(match case {
                            2 => len + 1,
                            3 => len - 1,
                            _ => 0,
                        })
                        .unwrap();
                }
                case != 8 || calls::count() - before < 3
            });
            assert_eq!(
                calls::take_reads(),
                [(
                    0,
                    limit as usize,
                    Some(if case == 6 { 0 } else { limit as usize })
                )]
            );
            if case == 1 {
                assert_eq!(result.unwrap_err(), Stop::Yield(IO_CEILING_REASON));
                check_counts(&r, &b, before, &[Fstat, Pread]);
                assert_eq!(held(&b), r.retained_bytes() as u64);
                continue;
            }
            check_counts(&r, &b, before, &[Fstat, Pread, Fstat]);
            match case {
                0 => {
                    match result.as_ref().unwrap() {
                        Ready::Pin(pin) => {
                            assert_eq!(pin.object(), &inspect(&File::open(&f.path).unwrap()))
                        }
                        Ready::Screen(value) => assert!(value.screen().snapshot.is_some()),
                    }
                    assert!(held(&b) > 0);
                    drop(result);
                    assert_eq!(b.remaining_window_io().unwrap(), 0);
                }
                2..=4 => assert_eq!(result.unwrap_err(), refused(Fault::Changed)),
                5 => assert_eq!(result.unwrap_err(), refused(Fault::Stamp)),
                8 => assert_eq!(result.unwrap_err(), refused(Fault::Cancelled)),
                6 => assert_eq!(
                    result.unwrap_err(),
                    refused(Fault::Short(if purpose == Purpose::Pin {
                        Site::Digest
                    } else {
                        Site::Snapshot
                    }))
                ),
                _ => unreachable!(),
            }
            assert_eq!(held(&b), 0);
        }
    }
}

pub(super) fn digest() {
    let f = ElfExportFactsFixture::new_provider();
    let file = File::open(&f.path).unwrap();
    let expected = inspect(&file);
    assert!(
        expected
            .exports
            .iter()
            .any(|(name, _)| name == "C_GetFunctionList")
    );
    let len = size(&f.path);
    let window = (len / 3) as usize;
    for case in 0..5 {
        let mut b = limited(1, window as u64);
        let mut r = open(&f.path, &mut b, Purpose::Pin);
        let baseline = trace();
        let mut next = 0;
        loop {
            let result = step(&mut r, &mut b);
            let reads = calls::take_reads();
            let n = window.min(len as usize - next);
            if next != 0 && case == 1 {
                assert_eq!(result.unwrap_err(), refused(Fault::Changed));
                assert!(reads.is_empty());
                break;
            }
            assert_eq!(reads, [(next as u64, n, Some(n))]);
            next += n;
            assert_eq!(r.ledger().moved, next as u64);
            assert_eq!(b.attempted_io_bytes(), next as u64);
            if next == len as usize {
                let Ready::Pin(pin) = result.unwrap() else {
                    panic!()
                };
                assert_eq!(pin.object(), &expected);
                assert_eq!(
                    calls::since(baseline)
                        .iter()
                        .filter(|op| **op == Fstat)
                        .count(),
                    next.div_ceil(window)
                );
                assert!(held(&b) > 0);
                if case == 3 {
                    let mut another = CaptureWorkBudget::default();
                    assert_eq!(
                        pin.checked(file.as_fd(), &mut another, &|| true)
                            .unwrap_err(),
                        refused(Fault::LostInput)
                    );
                } else if case == 4 {
                    let different = File::open("/bin/sh").unwrap();
                    assert_eq!(
                        pin.checked(different.as_fd(), &mut b, &|| true)
                            .unwrap_err(),
                        refused(Fault::Changed)
                    );
                } else {
                    assert_eq!(
                        pin.checked(file.as_fd(), &mut b, &|| true).unwrap(),
                        expected
                    );
                }
                break;
            }
            assert_eq!(result.unwrap_err(), Stop::Yield(IO_CEILING_REASON));
            assert_eq!(held(&b), r.retained_bytes() as u64);
            assert!(held(&b) > next as u64);
            b.pass_owner().end_pass();
            if case == 1 {
                OpenOptions::new()
                    .write(true)
                    .open(&f.path)
                    .unwrap()
                    .set_len(len + 1)
                    .unwrap();
            } else if case == 2 {
                let mut another = limited(1, window as u64);
                let before = calls::count();
                assert_eq!(
                    step(&mut r, &mut another).unwrap_err(),
                    refused(Fault::LostInput)
                );
                assert_eq!(step(&mut r, &mut b).unwrap_err(), refused(Fault::LostInput));
                assert_eq!(calls::count(), before);
                break;
            }
            calls::trace_reads();
        }
        assert_eq!(held(&b), 0);
        if case == 1 {
            OpenOptions::new()
                .write(true)
                .open(&f.path)
                .unwrap()
                .set_len(len)
                .unwrap();
        }
    }
}

pub(super) fn independent() {
    use crate::discovery::identity::{manifest_read_for_test, resume_reads_for_test};
    let f = ElfExportFactsFixture::new_provider();
    let manifest = File::open(&f.path).unwrap();
    let len = size(&f.path);
    let expected = inspect(&manifest);
    let window = len / 4;
    for cancel in [true, false] {
        let mut b = limited(1, window);
        let mut batch = 0;
        let mut r = open(&f.path, &mut b, Purpose::Pin);
        assert_eq!(
            step(&mut r, &mut b).unwrap_err(),
            Stop::Yield(IO_CEILING_REASON)
        );
        assert_eq!(r.ledger().moved, window);
        b.pass_owner().end_pass();
        let before = resume_reads_for_test();
        let (key, first) = manifest_read_for_test(&manifest, &mut b, &mut batch);
        assert!(first.is_err());
        let manifest_reads = resume_reads_for_test();
        assert!(manifest_reads > before);
        assert_eq!(b.pass_owner_ref().hash_resume_offset(&key), window);
        assert_eq!((batch, b.attempted_io_bytes()), (window, window * 2));
        assert!(b.inspected_file(&key).is_none());
        b.pass_owner().end_pass();
        if cancel {
            assert_eq!(
                r.advance(&mut b, &|| false).unwrap_err(),
                refused(Fault::Cancelled)
            );
            assert_eq!(held(&b), 0);
            r = open(&f.path, &mut b, Purpose::Pin);
        }
        let mut offset = if cancel { 0 } else { window };
        while offset < len {
            calls::trace_reads();
            let step = step(&mut r, &mut b);
            let n = (len - offset).min(window);
            assert_eq!(
                calls::take_reads(),
                [(offset, n as usize, Some(n as usize))]
            );
            offset += n;
            assert_eq!(r.ledger().moved, offset);
            assert_eq!(b.pass_owner_ref().hash_resume_offset(&key), window);
            assert!(b.inspected_file(&key).is_none());
            if offset == len {
                let Ready::Pin(pin) = step.unwrap() else {
                    panic!()
                };
                assert_eq!(pin.object(), &expected);
            } else {
                assert_eq!(step.unwrap_err(), Stop::Yield(IO_CEILING_REASON));
            }
            b.pass_owner().end_pass();
        }
        assert_eq!(held(&b), 0);
        assert_eq!(manifest_reads, resume_reads_for_test());
        let scan_paid = len + if cancel { window } else { 0 };
        assert_eq!(b.attempted_io_bytes(), scan_paid + window);
        // The manifest loop buys a terminating read. An exact window
        // therefore leaves the full charged prefix until the next pass.
        for i in 2..=len / window + 1 {
            let (same_key, result) = manifest_read_for_test(&manifest, &mut b, &mut batch);
            assert_eq!(key, same_key);
            assert_eq!(batch, len.min(i * window));
            assert_eq!(b.attempted_io_bytes(), scan_paid + batch);
            if i * window > len {
                assert_eq!(result.unwrap(), expected);
                assert_eq!(b.pass_owner_ref().hash_resume_offset(&key), 0);
                assert_eq!(b.inspected_file(&key).unwrap(), expected);
            } else {
                assert!(result.is_err());
                assert_eq!(b.pass_owner_ref().hash_resume_offset(&key), batch);
                b.pass_owner().end_pass();
            }
        }
        assert_eq!(batch, len);
    }
}

#[test]
fn the_collection_pays_attempts_plus_only_the_hash_stride() {
    use std::sync::{Arc, Mutex};
    for purpose in [Purpose::Pin, Purpose::Snapshot, Purpose::Raw] {
        for cut in 0..=7 {
            let checkpoints = Arc::new(Mutex::new(Vec::new()));
            let observed = Arc::clone(&checkpoints);
            let mut b = limited(37, 37);
            b.set_collection_work(CollectionWork::new(move |units| {
                let mut payments = observed.lock().unwrap();
                payments.push(units);
                payments.len() != cut
            }));
            let count = calls::count();
            let result = FileInput::open(File::open("/bin/sh").unwrap(), &mut b, purpose, &|| true)
                .and_then(|mut r| step(&mut r, &mut b));
            assert_eq!(
                result.unwrap_err(),
                if cut == 0 {
                    Stop::Yield(IO_CEILING_REASON)
                } else {
                    refused(Fault::Denied(COLLECTION_STOP_REASON))
                }
            );
            let expected = [
                0,
                1,
                0,
                0,
                1,
                if purpose == Purpose::Pin { 2 } else { 0 },
                0,
            ];
            let issued = match cut {
                1 | 2 => 0,
                3..=5 => 1,
                _ => 2,
            };
            assert_eq!(
                *checkpoints.lock().unwrap(),
                expected[..if cut == 0 { 7 } else { cut }]
            );
            assert_eq!(calls::since(count), [Fstat, Pread][..issued]);
            assert_eq!(b.attempted_io_bytes(), if issued == 2 { 37 } else { 0 });
            assert_eq!(b.work_units_count(), issued as u64);
            assert_eq!(held(&b), 0);
        }
    }
}

#[test]
fn a_stamp_retry_across_a_cut_keeps_its_interruption_count() {
    let f = ElfExportFactsFixture::new_provider();
    let mut b = CaptureWorkBudget::default();
    let mut r = open(&f.path, &mut b, Purpose::Snapshot);
    let at = calls::count();
    let armed = Cell::new(false);
    let current = || {
        if calls::count() > at {
            calls::fail_nth(Fstat, 0, libc::EINTR);
            armed.set(true);
        }
        true
    };
    let mut control = CaptureWorkBudget::default();
    let mut full = open(&f.path, &mut control, Purpose::Snapshot);
    drop(step(&mut full, &mut control).unwrap());
    let bound = u64::from(MAX_CONSECUTIVE_INTERRUPTED_READS);
    b.set_work_ceiling_for_test(control.work_units_count() - 1 + bound);
    let start = calls::count();
    let first = r.advance(&mut b, &current);
    calls::disarm();
    assert!(armed.get());
    assert_eq!(first.unwrap_err(), Stop::Yield(WORK_CEILING_REASON));
    let seen = calls::since(start);
    assert_eq!(seen[0], Pread);
    assert_eq!(&seen[1..], vec![Fstat; bound as usize]);
    b.pass_owner().end_pass();
    calls::fail_nth(Fstat, 0, libc::EINTR);
    let next = calls::count();
    assert_eq!(step(&mut r, &mut b).unwrap_err(), refused(Fault::Stamp));
    assert_eq!(calls::since(next), [Fstat]);
    assert_eq!(held(&b), 0);
}
