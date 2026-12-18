//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Custody through the parser and the identity worker.
use super::{
    CaptureWorkBudget, Cell, DeferredReason, FD_RESERVE, FdReserveTick, File, Filing, HandleTable,
    Handoff, Loss, LowerProof, MountTableCache, PinOutcome, Probe, Request, WaitCause, batch,
    mapped, pin_of, provider, request, stop,
};
use crate::discovery::handle_table::pending::input::ReadStep;
use crate::discovery::scan::{
    IO_CEILING_REASON, ScanLimits, WORK_CEILING_REASON, file_input::Purpose,
};
use crate::process::metered_io::syscall_test as calls;
use p11scope_manifest::elf::file_build::Fault;
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;

fn start(
    table: &mut HandleTable,
    req: Request<'_>,
    p: &Probe,
    b: &mut CaptureWorkBudget,
    purpose: Purpose,
) -> ReadStep {
    batch(table)
        .begin_input(req, b, purpose, || Ok(p.open()))
        .unwrap()
}

pub(super) fn completed_pin() {
    for purpose in [Purpose::Raw, Purpose::Snapshot, Purpose::Metadata] {
        let (f, mut m, probe) = provider();
        let (other, _, _) = provider();
        let link = f._dir.path().join("chosen");
        symlink(&f.path, &link).unwrap();
        m.path = link.display().to_string();
        let req = request(&f, &m);
        let mut table = HandleTable::continuing(2);
        table.reserve_rows(1);
        let mut b = CaptureWorkBudget::with_work_ceiling(2);
        let size = probe.witness.metadata().unwrap().len() as usize;
        let expected = p11scope_manifest::identity::inspect_file(&probe.witness).unwrap();
        let before = crate::discovery::identity::resume_reads_for_test();
        calls::trace_reads();
        let ReadStep::Parked {
            reason,
            cursor,
            ledger,
        } = start(&mut table, req, &probe, &mut b, purpose)
        else {
            panic!()
        };
        assert_eq!(reason, WORK_CEILING_REASON);
        let first = if purpose == Purpose::Snapshot {
            size
        } else {
            64
        };
        assert_eq!(calls::take_reads(), [(0, first, Some(first))]);
        assert_eq!((ledger.moved, ledger.attempts), (first as u64, 2));
        let retained = b.file_reservations.bytes();
        assert!(retained > first as u64);
        probe.check(1, 0);
        assert_eq!((table.stats().admits, table.len()), (1, 1));
        assert_eq!(
            batch(&mut table)
                .begin_input(req, &mut b, purpose, || panic!())
                .unwrap_err(),
            stop(WaitCause::BudgetStop, true)
        );
        let bundle = Handoff::take(table, &mut b).unwrap();
        assert_eq!(b.file_reservations.bytes(), 0);
        let (mut table, mut b) = bundle.install(|| true).unwrap();
        assert_eq!(b.file_reservations.bytes(), retained);
        std::fs::remove_file(&link).unwrap();
        symlink(&other.path, &link).unwrap();
        assert_ne!(
            pin_of(&File::open(&link).unwrap()).unwrap(),
            pin_of(&probe.witness).unwrap()
        );
        let lease = table.next_pending().unwrap();
        calls::trace_reads();
        let ReadStep::Screened {
            lease,
            screen,
            ledger,
        } = batch(&mut table)
            .resume_input(lease, &cursor, req, &mut b, purpose)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            screen.screen().snapshot.is_some(),
            purpose == Purpose::Snapshot
        );
        let rest = calls::take_reads();
        assert!(rest.iter().all(|(at, _, _)| *at > 0));
        assert_eq!(
            ledger.moved,
            first as u64 + rest.iter().map(|(_, n, _)| *n as u64).sum::<u64>()
        );
        drop(screen);
        assert_eq!(b.file_reservations.bytes(), 0);
        b.pass_owner().end_pass();
        b.set_work_ceiling_for_test(2);
        b.set_work_units_for_test(0);
        calls::trace_reads();
        let ReadStep::Parked {
            cursor,
            ledger,
            reason,
        } = batch(&mut table)
            .start_pin(lease, &cursor, req, &mut b)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(reason, WORK_CEILING_REASON);
        assert_eq!((ledger.moved, ledger.attempts), (size as u64, 2));
        assert!(b.file_reservations.bytes() >= size as u64);
        let (mut table, mut b) = Handoff::take(table, &mut b)
            .unwrap()
            .install(|| true)
            .unwrap();
        let lease = table.next_pending().unwrap();
        let ReadStep::Pinned { winner, ledger } = batch(&mut table)
            .resume_input(lease, &cursor, req, &mut b, Purpose::Pin)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(ledger.moved, size as u64);
        let closed = batch(&mut table).close_input(winner, req, &m).unwrap();
        assert!(b.file_reservations.bytes() > 0);
        let identity = Cell::new(0);
        let (meta, held) = batch(&mut table)
            .promote(
                closed,
                req,
                &mut MountTableCache::default(),
                &mut b,
                &|file| {
                    assert_eq!(file.as_raw_fd(), probe.live.get().unwrap());
                    identity.set(identity.get() + 1);
                    Ok(mapped(&m))
                },
            )
            .unwrap();
        assert_eq!(identity.get(), 1);
        assert_eq!(crate::discovery::identity::resume_reads_for_test(), before);
        assert_eq!(calls::take_reads(), [(0, size, Some(size))]);
        assert_eq!(meta.sha256, expected.identity.sha256.unwrap());
        assert_eq!(meta.pin, pin_of(&probe.witness).unwrap());
        assert_eq!(meta.mapped, Some(mapped(&m)));
        assert_eq!(held.handle.as_raw_fd(), probe.live.get().unwrap());
        assert_eq!(b.file_reservations.bytes(), 0);
        assert_eq!((table.stats().admits, table.len()), (1, 1));
        probe.check(1, 0);
        drop(held);
        probe.check(1, 1);
        assert!(table.next_pending().is_none());
    }
}

#[test]
fn a_cut_preserves_only_the_issuing_row_and_its_file_budget() {
    let (a, m, _) = provider();
    let req = request(&a, &m);
    for case in 0..11 {
        let probe = Probe::new(&a.path);
        let mut table = HandleTable::continuing(1);
        let mut b = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: 500_000,
            total_bytes: 11,
        });
        let ReadStep::Parked {
            reason,
            cursor,
            ledger,
        } = start(&mut table, req, &probe, &mut b, Purpose::Raw)
        else {
            panic!()
        };
        assert_eq!((reason, ledger.moved), (IO_CEILING_REASON, 11));
        assert!(b.file_reservations.bytes() > 11);
        let lease = table.next_pending().unwrap();
        probe.check(1, 0);
        b.pass_owner().end_pass();
        calls::trace_reads();
        let cause = match case {
            0 => batch(&mut table).park(lease, req).unwrap_err(),
            1 => batch(&mut table)
                .close(lease, &cursor, req, |_| panic!())
                .err()
                .unwrap(),
            2 => batch(&mut table)
                .start_pin(lease, &cursor, req, &mut b)
                .unwrap_err(),
            3 => batch(&mut table)
                .resume_input(lease, &cursor, req, &mut b, Purpose::Snapshot)
                .unwrap_err(),
            4 => batch(&mut table)
                .resume_input(
                    lease,
                    &cursor,
                    req,
                    &mut CaptureWorkBudget::default(),
                    Purpose::Raw,
                )
                .unwrap_err(),
            5 => batch(&mut table)
                .resume_input(
                    lease,
                    &cursor,
                    Request {
                        path: "another",
                        ..req
                    },
                    &mut b,
                    Purpose::Raw,
                )
                .unwrap_err(),
            6 => batch(&mut table)
                .resume_input(
                    lease,
                    &cursor,
                    Request {
                        current: &|| false,
                        ..req
                    },
                    &mut b,
                    Purpose::Raw,
                )
                .unwrap_err(),
            7 => {
                table.bind_job(|| false);
                batch(&mut table)
                    .resume_input(lease, &cursor, req, &mut b, Purpose::Raw)
                    .unwrap_err()
            }
            8 => {
                table.reserve_rows(1);
                batch(&mut table)
                    .resume_input(lease, &cursor, req, &mut b, Purpose::Raw)
                    .unwrap_err()
            }
            9 => {
                let mut other = HandleTable::continuing(1);
                batch(&mut other)
                    .resume_input(lease, &cursor, req, &mut b, Purpose::Raw)
                    .unwrap_err()
            }
            _ => {
                let n = std::fs::metadata(&a.path).unwrap().len();
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&a.path)
                    .unwrap()
                    .set_len(n + 1)
                    .unwrap();
                batch(&mut table)
                    .resume_input(lease, &cursor, req, &mut b, Purpose::Raw)
                    .unwrap_err()
            }
        };
        assert_eq!(
            cause,
            match case {
                0 | 1 | 3 => Loss::Selection,
                2 | 4 => Loss::Input(Fault::LostInput),
                5 | 9 => Loss::Stale,
                6 | 7 => Loss::Cancelled,
                8 => Loss::LostReservation,
                _ => Loss::Input(Fault::Changed),
            },
            "{case}"
        );
        assert!(calls::take_reads().is_empty());
        assert_eq!(
            (
                table.stats().admits,
                table.len(),
                b.file_reservations.bytes()
            ),
            (1, 0, 0)
        );
        probe.check(1, 1);
    }
}

#[test]
fn unadmitted_and_one_shot_readers_never_strand_a_row() {
    let (f, m, _) = provider();
    let req = request(&f, &m);
    for case in 0..9 {
        let probe = Probe::new(&f.path);
        let mut table = HandleTable::continuing(1);
        let mut b = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: 100,
            total_bytes: 17,
        });
        if case == 0 {
            table.reserve_rows(1);
        }
        let tick = FdReserveTick::from_counts(1, FD_RESERVE + 1);
        let reason = if case == 5 {
            DeferredReason::Inspect
        } else {
            DeferredReason::Live
        };
        let mut files = Filing::Acquire(&mut table, reason)
            .scan_files((case == 1).then_some(&tick), 0)
            .unwrap();
        let purpose = if case == 2 {
            Purpose::Pin
        } else {
            Purpose::Raw
        };
        let valid = Cell::new(true);
        if case == 4 {
            b.set_work_ceiling_for_test(0);
        }
        if case == 8 {
            b.set_work_ceiling_for_test(2);
            b.set_work_units_for_test(2);
        }
        if case == 7 {
            calls::fail_nth(crate::process::metered_io::NativeOp::Pread, 0, libc::EIO);
        }
        let permission = Request {
            current: &|| valid.get(),
            ..req
        };
        calls::trace_reads();
        let result = files.begin_input(permission, &mut b, purpose, || {
            if case == 6 {
                return Err(PinOutcome::Unproven {
                    cause: super::UnprovenCause::OpenFailed,
                    reason: "open".into(),
                });
            }
            if case == 3 {
                valid.set(false);
            }
            Ok(probe.open())
        });
        let cause = result.unwrap_err();
        assert_eq!(
            cause,
            match case {
                0 => stop(WaitCause::BudgetStop, true),
                1 => stop(WaitCause::ReserveStop, true),
                2 => Loss::Selection,
                3 => Loss::Cancelled,
                4 | 8 => Loss::Input(Fault::Denied(WORK_CEILING_REASON)),
                5 => Loss::OneShot,
                6 => Loss::Pin(PinOutcome::Unproven {
                    cause: super::UnprovenCause::OpenFailed,
                    reason: "open".into()
                }),
                _ => Loss::Input(Fault::Read(
                    p11scope_manifest::elf::file_build::Site::Header
                )),
            }
        );
        let opens = usize::from(matches!(case, 3..=5 | 7 | 8));
        probe.check(opens, opens);
        let reads = calls::take_reads();
        match case {
            5 => assert_eq!(reads, [(0, 17, Some(17))]),
            7 => assert_eq!(reads, [(0, 17, None)]),
            _ => assert!(reads.is_empty()),
        }
        assert_eq!((table.len(), b.file_reservations.bytes()), (0, 0));
        assert!(table.next_pending().is_none());
    }
}

#[test]
fn the_selected_lower_gets_its_own_screen_and_keeps_its_mapping_witness() {
    let (a, mut m, _) = provider();
    let (w, _, _) = provider();
    m.pre_copy_up = Some(3);
    let req = request(&a, &m);
    for case in 0..7 {
        let mut table = HandleTable::continuing(1);
        let mut b = CaptureWorkBudget::default();
        let top = Probe::new(&a.path);
        let lower = Probe::new(&w.path);
        let tick = FdReserveTick::from_counts(1, FD_RESERVE + if case == 0 { 2 } else { 3 });
        let mut files = Filing::Acquire(&mut table, DeferredReason::Live)
            .scan_files(Some(&tick), 0)
            .unwrap();
        let ReadStep::Screened { lease, .. } = files
            .begin_input(req, &mut b, Purpose::Raw, || Ok(top.open()))
            .unwrap()
        else {
            panic!()
        };
        let obsolete = lease.cursor();
        calls::trace_reads();
        let result = files.lower_input(lease, &obsolete, req, &mut b, || {
            top.check(1, 0);
            Ok(LowerProof {
                file: lower.open(),
                mapped: mapped(&m),
                candidate: 3,
            })
        });
        top.check(1, 1);
        if case == 0 {
            assert_eq!(result.unwrap_err(), stop(WaitCause::ReserveStop, true));
            assert!(calls::take_reads().is_empty());
            lower.check(0, 0);
            continue;
        }
        let ReadStep::Screened { lease, ledger, .. } = result.unwrap() else {
            panic!()
        };
        let cursor = lease.cursor();
        let reads = calls::take_reads();
        assert_eq!(reads[0], (0, 64, Some(64)));
        assert_eq!(
            ledger.moved,
            reads.iter().map(|(_, n, _)| *n as u64).sum::<u64>()
        );
        assert_eq!((table.stats().admits, table.len()), (2, 1));
        lower.check(1, 0);
        let mut files = batch(&mut table);
        match case {
            1 => assert_eq!(
                files.start_pin(lease, &obsolete, req, &mut b).unwrap_err(),
                Loss::Stale
            ),
            2 => assert_eq!(
                files
                    .lower_input(lease, &cursor, req, &mut b, || panic!())
                    .unwrap_err(),
                Loss::Selection
            ),
            _ => {
                let ReadStep::Pinned { winner, .. } =
                    files.start_pin(lease, &cursor, req, &mut b).unwrap()
                else {
                    panic!()
                };
                let mut module = m.clone();
                if case == 3 {
                    module.pre_copy_up = Some(4);
                }
                if case == 4 {
                    module.mapped_identity = None;
                }
                let closed = files.close_input(winner, req, &module);
                if matches!(case, 3 | 4) {
                    assert_eq!(closed.err(), Some(Loss::Selection));
                } else {
                    let mut other = CaptureWorkBudget::default();
                    let budget = if case == 5 { &mut other } else { &mut b };
                    let result = files.promote(
                        closed.unwrap(),
                        req,
                        &mut MountTableCache::default(),
                        budget,
                        &|_| panic!("repeated a proved identity"),
                    );
                    if case == 5 {
                        assert_eq!(result.err(), Some(Loss::Input(Fault::LostInput)));
                    } else {
                        let (meta, held) = result.unwrap();
                        assert!(meta.pre_copy_up);
                        assert_eq!(meta.pin, pin_of(&lower.witness).unwrap());
                        assert_eq!(meta.mapped, Some(mapped(&m)));
                        assert_eq!(held.handle.as_raw_fd(), lower.live.get().unwrap());
                        drop(held);
                    }
                }
            }
        }
        lower.check(1, 1);
        assert_eq!(b.file_reservations.bytes(), 0);
    }
}

#[test]
fn the_last_identity_check_rejects_changes_denial_and_expiry() {
    use super::UnprovenCause;
    use crate::process::metered_io::NativeOp::Fstat;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    for case in 0..10 {
        let (f, m, probe) = provider();
        let valid = Arc::new(AtomicBool::new(true));
        let current = || case != 4 || valid.load(Ordering::SeqCst);
        let req = Request {
            current: &current,
            ..request(&f, &m)
        };
        let mut table = HandleTable::continuing(1);
        let mut b = CaptureWorkBudget::default();
        if case == 5 {
            let job = Arc::clone(&valid);
            table.bind_job(move || job.load(Ordering::SeqCst));
        }
        let ReadStep::Screened { lease, .. } = start(&mut table, req, &probe, &mut b, Purpose::Raw)
        else {
            panic!()
        };
        let cursor = lease.cursor();
        let ReadStep::Pinned { winner, .. } = batch(&mut table)
            .start_pin(lease, &cursor, req, &mut b)
            .unwrap()
        else {
            panic!()
        };
        let mut different = m.clone();
        if case == 6 {
            different.path.push('x');
        }
        let result = batch(&mut table).close_input(winner, req, &different);
        if case == 6 {
            assert_eq!(result.err(), Some(Loss::Selection));
            probe.check(1, 1);
            continue;
        }
        if case == 7 {
            let active = Arc::clone(&valid);
            b.set_collection_work(crate::discovery::scan::CollectionWork::new(move |_| {
                active.load(Ordering::SeqCst)
            }));
        }
        let baseline = Cell::new(None);
        let outcome = batch(&mut table).promote(
            result.unwrap(),
            req,
            &mut MountTableCache::default(),
            &mut b,
            &|file| {
                assert_eq!(file.as_raw_fd(), probe.live.get().unwrap());
                assert!(baseline.replace(Some(calls::count())).is_none());
                match case {
                    1 => std::fs::OpenOptions::new()
                        .write(true)
                        .open(&f.path)
                        .unwrap()
                        .set_len(11)
                        .unwrap(),
                    2 => calls::fail_nth(Fstat, 0, libc::EIO),
                    3 => calls::fail_nth(Fstat, 1, libc::EIO),
                    4 | 5 | 7 => valid.store(false, Ordering::SeqCst),
                    8 => return Err("unavailable".into()),
                    9 => {
                        let mut other = mapped(&m);
                        other.identity.ino += 1;
                        return Ok(other);
                    }
                    _ => {}
                }
                Ok(mapped(&m))
            },
        );
        calls::disarm();
        let after = calls::since(baseline.get().unwrap());
        let meta = after.into_iter().filter(|op| *op == Fstat).count();
        let expected = match case {
            0 | 3 | 8 => 2,
            1 | 2 => 1,
            _ => 0,
        };
        assert_eq!(meta, expected, "case {case}");
        if matches!(case, 0 | 8) {
            let (meta, h) = outcome.unwrap();
            assert_eq!(meta.mapped, (case == 0).then(|| mapped(&m)));
            drop(h);
        } else {
            let loss = outcome.err().unwrap();
            match case {
                1 => assert!(matches!(
                    loss,
                    Loss::Pin(PinOutcome::Unproven {
                        cause: UnprovenCause::ChangedMidRead,
                        ..
                    })
                )),
                2 => assert!(matches!(
                    loss,
                    Loss::Pin(PinOutcome::Unproven {
                        cause: UnprovenCause::IdentityUnreadable,
                        ..
                    })
                )),
                3 => assert_eq!(loss, Loss::Input(Fault::Stamp)),
                4 | 5 => assert_eq!(loss, Loss::Cancelled),
                7 => assert!(matches!(
                    loss,
                    Loss::Pin(PinOutcome::Unproven {
                        cause: UnprovenCause::CollectionStopped,
                        ..
                    })
                )),
                9 => assert!(matches!(
                    loss,
                    Loss::Pin(PinOutcome::Unproven {
                        cause: UnprovenCause::IdentityMismatch,
                        ..
                    })
                )),
                _ => panic!(),
            }
            assert_eq!(table.len(), 0);
        }
        assert_eq!(b.file_reservations.bytes(), 0);
        probe.check(1, 1);
    }
}

#[test]
fn lower_selection_confirms_the_upper_on_both_sides() {
    use crate::process::metered_io::NativeOp::Fstat;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    for case in 0..11 {
        let (a, m, top) = provider();
        let (_w, _, lower) = provider();
        let mut table = HandleTable::continuing(1);
        let mut b = CaptureWorkBudget::default();
        let req = request(&a, &m);
        if case == 10 {
            batch(&mut table).at_last_generation();
        }
        let ReadStep::Screened { lease, .. } = start(&mut table, req, &top, &mut b, Purpose::Raw)
        else {
            panic!()
        };
        let cursor = lease.cursor();
        let active = Arc::new(AtomicBool::new(true));
        let current = || case == 6 || (case != 8 && active.load(Ordering::SeqCst));
        let job = Arc::clone(&active);
        table.bind_job(move || case != 6 || job.load(Ordering::SeqCst));
        let selected = Cell::new(0);
        let alter = || {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&a.path)
                .unwrap()
                .set_len(11)
                .unwrap()
        };
        match case {
            0..=2 => calls::fail_nth(Fstat, case, libc::EIO),
            3 => alter(),
            _ => {}
        }

        let mut budget = if case == 7 {
            CaptureWorkBudget::default()
        } else {
            b
        };
        calls::trace_reads();
        let before = calls::count();
        let result = batch(&mut table).lower_input(
            lease,
            &cursor,
            Request {
                current: &current,
                ..req
            },
            &mut budget,
            || {
                selected.set(selected.get() + 1);
                if case == 4 {
                    alter()
                }
                if case == 5 || case == 6 {
                    active.store(false, Ordering::SeqCst);
                }
                if case == 9 {
                    return Err(PinOutcome::Unproven {
                        cause: super::UnprovenCause::OpenFailed,
                        reason: "lower".into(),
                    });
                }
                Ok(LowerProof {
                    file: lower.open(),
                    mapped: mapped(&m),
                    candidate: 3,
                })
            },
        );
        calls::disarm();
        let want = match case {
            0..=2 => Loss::Input(Fault::Stamp),
            3 | 4 => Loss::Input(Fault::Changed),
            5 | 6 => Loss::Input(Fault::Cancelled),
            7 => Loss::Input(Fault::LostInput),
            8 => Loss::Cancelled,
            10 => Loss::Exhausted,
            _ => Loss::Pin(PinOutcome::Unproven {
                cause: super::UnprovenCause::OpenFailed,
                reason: "lower".into(),
            }),
        };
        assert_eq!(result.unwrap_err(), want, "case {case}");
        let stamps = match case {
            1 | 4 => 2,
            2 => 3,
            7 | 8 | 10 => 0,
            _ => 1,
        };
        assert_eq!(
            calls::since(before)
                .into_iter()
                .filter(|op| *op == Fstat)
                .count(),
            stamps,
            "case {case}"
        );
        assert_eq!(
            selected.get(),
            usize::from(matches!(case, 1 | 2 | 4 | 5 | 6 | 9))
        );
        let opened = usize::from(matches!(case, 1 | 2 | 4 | 5 | 6));
        top.check(1, 1);
        lower.check(opened, opened);
        assert!(calls::take_reads().is_empty());
        assert_eq!(
            (
                table.stats().admits,
                table.len(),
                budget.file_reservations.bytes()
            ),
            (1, 0, 0)
        );
    }
}

#[test]
fn close_and_promotion_reject_a_changed_request_before_publication() {
    for case in 0..8 {
        let (f, m, p) = provider();
        let req = request(&f, &m);
        let mut table = HandleTable::continuing(1);
        let mut b = CaptureWorkBudget::default();
        let ReadStep::Screened { lease, .. } = start(&mut table, req, &p, &mut b, Purpose::Raw)
        else {
            panic!()
        };
        let cursor = lease.cursor();
        let ReadStep::Pinned { winner, .. } = batch(&mut table)
            .start_pin(lease, &cursor, req, &mut b)
            .unwrap()
        else {
            panic!()
        };
        let bad = match case % 4 {
            0 => Request {
                current: &|| false,
                ..req
            },
            1 => Request {
                path: "changed",
                ..req
            },
            2 => {
                if case == 2 {
                    table.bind_job(|| false);
                }
                req
            }
            _ => {
                if case == 3 {
                    table.reserve_rows(1);
                }
                req
            }
        };
        let result = if case < 4 {
            batch(&mut table).close_input(winner, bad, &m).err()
        } else {
            // Change the job or demand after closing for these cases.
            let closed = batch(&mut table).close_input(winner, req, &m).unwrap();
            if case == 6 {
                table.bind_job(|| false);
            }
            if case == 7 {
                table.reserve_rows(1);
            }
            batch(&mut table)
                .promote(
                    closed,
                    bad,
                    &mut MountTableCache::default(),
                    &mut b,
                    &|_| panic!(),
                )
                .err()
        };
        assert_eq!(
            result,
            Some(match case % 4 {
                0 | 2 => Loss::Cancelled,
                1 => Loss::Stale,
                _ => Loss::LostReservation,
            }),
            "case {case}"
        );
        assert_eq!((table.len(), b.file_reservations.bytes()), (0, 0));
        p.check(1, 1);
    }
}

#[test]
fn the_job_and_request_must_cover_each_read() {
    use crate::process::metered_io::NativeOp::{Fstat, Pread};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    for case in 0..8 {
        let (f, m, p) = provider();
        let issued = request(&f, &m);
        let mut table = HandleTable::continuing(1);
        let available = Arc::new(AtomicBool::new(true));
        let active = Arc::clone(&available);
        let initial = calls::count();
        let first = move || calls::since(initial).contains(&Pread);
        table.bind_job(move || active.load(Ordering::SeqCst) && (case != 2 || !first()));
        let mut b = CaptureWorkBudget::default();
        let req = Request {
            current: &|| case != 3 || !first(),
            ..issued
        };
        calls::trace_reads();
        let mut files = batch(&mut table);
        let result = if case < 4 {
            files.begin_input(req, &mut b, Purpose::Raw, || {
                if case == 0 {
                    available.store(false, Ordering::SeqCst);
                }
                if case == 1 {
                    calls::fail_nth(Fstat, 0, libc::EIO);
                }
                Ok(p.open())
            })
        } else {
            let lease = files.begin_pending(req, || Ok(p.open())).unwrap();
            let cursor = lease.cursor();
            let bad = Request {
                current: &|| case < 6,
                ..req
            };
            if case % 2 == 0 {
                files.resume_input(lease, &cursor, bad, &mut b, Purpose::Raw)
            } else {
                files.lower_input(lease, &cursor, bad, &mut b, || panic!())
            }
        };
        let expected = match case {
            0 => Loss::Input(Fault::Cancelled),
            1 => Loss::Input(Fault::Stamp),
            4 | 5 => Loss::Selection,
            _ => Loss::Cancelled,
        };
        assert_eq!(result.unwrap_err(), expected, "case {case}");
        let reads = calls::take_reads();
        if case == 2 || case == 3 {
            assert_eq!(reads, [(0, 64, Some(64))]);
            assert_eq!(b.attempted_io_bytes(), 64);
        } else {
            assert!(reads.is_empty());
            assert_eq!(b.attempted_io_bytes(), 0);
        }
        let stamps = calls::since(initial)
            .iter()
            .filter(|op| **op == Fstat)
            .count();
        if case < 4 {
            assert_eq!(stamps, usize::from(case != 0));
        }
        assert_eq!((table.len(), b.file_reservations.bytes()), (0, 0));
        assert!(table.next_pending().is_none());
        p.check(1, 1);
    }
}
