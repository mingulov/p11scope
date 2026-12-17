//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Selection, validation and revocation of a pending open.

use super::{
    CaptureWorkBudget, Cell, DeferredReason, FD_RESERVE, FdReserveTick, File, Filing, HandleTable,
    Loss, LowerProof, MountTableCache, PinOutcome, Probe, ProcessView, ProcessViewId, Request,
    ScannedModule, UnprovenCause, WaitCause, batch, finish, mapped, pin_of, provider, request,
    start, stop,
};
use std::os::fd::AsRawFd;

// The path changes while the cursor is parked. Both opens have the
// same bytes. Only one has the original open description and stamp.
#[test]
fn closing_and_filing_use_the_original_open_even_after_path_replacement() {
    use std::os::unix::fs::symlink;
    let (mut a, mut module, probe) = provider();
    // Retain a completed scan even on filesystems where the pin
    // inspection itself is deliberately ineligible for caching.
    let mut budget = CaptureWorkBudget::default();
    a.maps_reads = 0;
    a.run(&mut budget).unwrap();
    assert!(budget.retained_counts().bytes > 0);
    let (b, _, _) = provider();
    let alias = a._dir.path().join("chosen");
    symlink(&a.path, &alias).unwrap();
    module.path = alias.display().to_string();
    let r = request(&a, &module);
    let mut table = HandleTable::new(1);
    let mut files = batch(&mut table);
    let lease = start(&mut files, r, &probe);
    files.park(lease, r).unwrap();
    std::fs::remove_file(&alias).unwrap();
    symlink(&b.path, &alias).unwrap();
    assert_ne!(
        pin_of(&File::open(&alias).unwrap()).unwrap(),
        pin_of(&probe.witness).unwrap()
    );
    let lease = table.next_pending().unwrap();
    let held = finish(
        &mut batch(&mut table),
        lease,
        r,
        &module,
        &probe,
        &mut budget,
    )
    .unwrap();
    // Discarding all completed file receipts must neither drop
    // this reference early nor keep the file alive after its last pin.
    assert!(budget.retained_file_bytes_recount() > 0);
    drop(budget.take_retained_file_facts());
    assert_eq!(budget.retained_file_bytes_recount(), 0);
    probe.check(1, 0);
    drop(held);
    probe.check(1, 1);
    assert_eq!(table.prune(1).reaped, 1);
}

fn lower(probe: &Probe, module: &ScannedModule) -> LowerProof {
    LowerProof {
        file: probe.open(),
        mapped: mapped(module),
        candidate: 3,
    }
}

#[test]
fn lower_selection_pays_once_retires_the_upper_and_binds_the_winner() {
    let (a, mut module, _) = provider();
    let (b, _, _) = provider();
    module.pre_copy_up = Some(3);
    let r = request(&a, &module);
    for mode in 0..8 {
        let upper = Probe::new(&a.path);
        let winner = Probe::new(&b.path);
        let mut table = HandleTable::new(1);
        let mut tick = FdReserveTick::from_counts(1, FD_RESERVE + if mode == 0 { 2 } else { 3 });
        let mut files = Filing::Acquire(&mut table, DeferredReason::Initial)
            .scan_files(Some(&tick), 0)
            .unwrap();
        let lease = start(&mut files, r, &upper);
        let obsolete = lease.cursor();
        let selected = files.select_lower(lease, &obsolete, r, || {
            upper.check(1, 0);
            Ok(lower(&winner, &module))
        });
        upper.check(1, 1);
        if mode == 0 {
            assert_eq!(selected.unwrap_err(), stop(WaitCause::ReserveStop, true));
            winner.check(0, 0);
            assert_eq!((table.stats().admits, table.len()), (1, 0));
            continue;
        }
        let lease = selected.unwrap();
        winner.check(1, 0);
        files.park(lease, r).unwrap();
        assert_eq!((table.stats().admits, table.len()), (2, 1));
        tick.note_opened_n(table.stats().admits);
        assert_eq!(tick.opened_for_test(), 2);
        let lease = table.next_pending().unwrap();
        let mut files = Filing::Acquire(&mut table, DeferredReason::Initial)
            .scan_files(Some(&tick), 0)
            .unwrap();
        let current = lease.cursor();
        let mut changed = module.clone();
        let mut budget = CaptureWorkBudget::default();
        match mode {
            1 => assert_eq!(
                files
                    .resume(lease, &obsolete, r, |_| panic!("upper revived"))
                    .unwrap_err(),
                Loss::Stale
            ),
            2..=4 => {
                match mode {
                    2 => changed.pre_copy_up = None,
                    3 => changed.pre_copy_up = Some(4),
                    _ => changed.mapped_identity.as_mut().unwrap().ino += 1,
                }
                assert_eq!(
                    finish(&mut files, lease, r, &changed, &winner, &mut budget).unwrap_err(),
                    Loss::Selection
                );
            }
            5 | 6 => {
                let closed = files.close(lease, &current, r, |_| Ok(&module)).unwrap();
                let result = files.promote(
                    closed,
                    r,
                    &mut MountTableCache::default(),
                    &mut budget,
                    &|file| {
                        assert_eq!(file.as_raw_fd(), winner.live.get().unwrap());
                        if mode == 5 {
                            return Err("no witness".into());
                        }
                        let mut other = mapped(&module);
                        other.identity.ino += 1;
                        Ok(other)
                    },
                );
                let want = if mode == 5 {
                    UnprovenCause::ProofMissing
                } else {
                    UnprovenCause::IdentityMismatch
                };
                assert!(
                    matches!(result,Err(Loss::Pin(PinOutcome::Unproven{cause,..})) if cause==want)
                );
            }
            _ => {
                let lease = files
                    .resume(lease, &current, r, |input| {
                        assert_eq!(input.descriptor(), winner.live.get().unwrap());
                        assert_eq!(input.stamp(), pin_of(&winner.witness).unwrap());
                        Ok(())
                    })
                    .unwrap();
                let held = finish(&mut files, lease, r, &module, &winner, &mut budget).unwrap();
                assert_eq!(table.len(), 1);
                assert!(held.inserted);
                drop(held);
                assert_eq!(table.prune(1).reaped, 1);
            }
        }
        assert_eq!((table.stats().admits, table.len()), (2, 0));
        winner.check(1, 1);
    }
}

#[test]
fn view_subject_and_selection_have_to_match_at_each_cut() {
    let (a, module, probe) = provider();
    let (b, other, _) = provider();
    let r = request(&a, &module);
    let another = ProcessView::open(ProcessViewId(72), std::process::id()).unwrap();
    let requests = [
        Request {
            key: other.key,
            ..r
        },
        Request {
            path: &other.path,
            ..r
        },
        Request {
            view: &another,
            ..r
        },
        Request { view: &b.view, ..r },
    ];
    let mut table = HandleTable::new(1);
    let mut files = batch(&mut table);
    let mut times = 0;
    for req in requests {
        let lease = start(&mut files, r, &probe);
        let cursor = lease.cursor();
        let result = files.resume(lease, &cursor, req, |_| panic!("wrong subject"));
        assert_eq!(result.unwrap_err(), Loss::Stale);
        times += 1;
        probe.check(times, times);
    }
    for i in 0..5 {
        let mut changed = module.clone();
        match i {
            0 => changed.key = other.key,
            1 => changed.path = other.path.clone(),
            2 => changed.view = another.id(),
            3 => changed.mount_namespace.inode += 1,
            _ => changed.pre_copy_up = Some(0),
        }
        let lease = start(&mut files, r, &probe);
        let cursor = lease.cursor();
        assert!(matches!(
            files.close(lease, &cursor, r, |_| Ok(&changed)),
            Err(Loss::Selection)
        ));
        times += 1;
        probe.check(times, times);
    }
    let lease = start(&mut files, r, &probe);
    assert_eq!(
        Filing::Acquire(&mut table, DeferredReason::Inspect)
            .scan_files(None, 0)
            .unwrap()
            .park(lease, r),
        Err(Loss::Stale)
    );
    probe.check(times + 1, times + 1);
    assert_eq!(table.len(), 0);
}

#[test]
fn a_stop_or_cancellation_cannot_publish_or_strand_a_file() {
    let (a, module, _) = provider();
    let (b, _, _) = provider();
    for cut in 0..11 {
        let mut table = HandleTable::new(1);
        let probe = Probe::new(&a.path);
        let next = Probe::new(&b.path);
        let valid = Cell::new(cut != 0);
        let current = || valid.get();
        let r = Request {
            current: &current,
            ..request(&a, &module)
        };
        let mut files = batch(&mut table);
        let cancelled = || {
            valid.set(false);
        };
        let issued = files.begin_pending(r, || {
            assert!(current());
            if cut == 1 {
                cancelled()
            }
            Ok(probe.open())
        });
        if cut <= 1 {
            assert_eq!(issued.unwrap_err(), Loss::Cancelled);
            probe.check(cut, cut);
            assert_eq!((table.len(), table.stats().admits), (0, 0));
            continue;
        }
        let lease = issued.unwrap();
        let token = lease.cursor();
        let loss = match cut {
            2 => {
                cancelled();
                files.park(lease, r).unwrap_err()
            }
            3 => {
                cancelled();
                files
                    .resume(lease, &token, r, |_| panic!("cancelled read"))
                    .unwrap_err()
            }
            4 => files
                .resume(lease, &token, r, |_| {
                    cancelled();
                    Ok(())
                })
                .unwrap_err(),
            5 => files
                .select_lower(lease, &token, r, || {
                    cancelled();
                    Ok(lower(&next, &module))
                })
                .unwrap_err(),
            6 => files
                .close(lease, &token, r, |_| {
                    cancelled();
                    Ok(&module)
                })
                .err()
                .unwrap(),
            7 | 8 => {
                let closed = files.close(lease, &token, r, |_| Ok(&module)).unwrap();
                if cut == 7 {
                    cancelled()
                }
                files
                    .promote(
                        closed,
                        r,
                        &mut MountTableCache::default(),
                        &mut CaptureWorkBudget::default(),
                        &|_| {
                            assert_eq!(cut, 8);
                            cancelled();
                            Ok(mapped(&module))
                        },
                    )
                    .err()
                    .expect("cancelled proof")
            }
            9 => files
                .resume(lease, &token, r, |_| Err(Loss::Selection))
                .unwrap_err(),
            _ => files
                .close(lease, &token, r, |_| Err(Loss::Selection))
                .err()
                .unwrap(),
        };
        assert_eq!(
            loss,
            if cut >= 9 {
                Loss::Selection
            } else {
                Loss::Cancelled
            }
        );
        let wins = usize::from(cut == 5);
        next.check(wins, wins);
        probe.check(1, 1);
        assert_eq!(
            (table.len(), table.stats().admits, table.stats().shares),
            (0, 1, 0)
        );
    }
}

#[test]
fn a_stamp_change_before_during_or_after_close_revokes_the_pin() {
    for cut in 0..5 {
        let (a, module, probe) = provider();
        let r = request(&a, &module);
        let change = || {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&a.path)
                .unwrap()
                .write_all(&[1])
                .unwrap();
        };
        let mut table = HandleTable::new(1);
        let mut files = batch(&mut table);
        let lease = start(&mut files, r, &probe);
        let token = lease.cursor();
        if cut == 0 {
            change()
        }
        let loss = match cut {
            0 | 1 => files
                .resume(lease, &token, r, |_| {
                    assert_eq!(cut, 1);
                    change();
                    Ok(())
                })
                .unwrap_err(),
            2 => files
                .close(lease, &token, r, |_| {
                    change();
                    Ok(&module)
                })
                .err()
                .unwrap(),
            _ => {
                let closed = files.close(lease, &token, r, |_| Ok(&module)).unwrap();
                if cut == 3 {
                    change()
                }
                files
                    .promote(
                        closed,
                        r,
                        &mut MountTableCache::default(),
                        &mut CaptureWorkBudget::default(),
                        &|file| {
                            assert_eq!(cut, 4);
                            assert_eq!(file.as_raw_fd(), probe.live.get().unwrap());
                            change();
                            Ok(mapped(&module))
                        },
                    )
                    .err()
                    .expect("changed proof")
            }
        };
        if cut == 4 {
            assert!(matches!(
                loss,
                Loss::Pin(PinOutcome::Unproven {
                    cause: UnprovenCause::ChangedMidRead,
                    ..
                })
            ));
        } else {
            assert_eq!(loss, Loss::Changed)
        }
        assert_eq!(table.len(), 0);
        probe.check(1, 1);
    }
}

// A second selection must not extend or reuse the upper's authority.
// A changed upper, an intervening failure and a second lower are
// independent exits, each releasing the selected file exactly once.
#[test]
fn lower_refusals_close_each_open_and_keep_the_actual_reason() {
    for mode in 0..3 {
        let (a, module, upper) = provider();
        let (_b, _, other) = provider();
        let r = request(&a, &module);
        let mut table = HandleTable::new(1);
        let mut files = batch(&mut table);
        let lease = start(&mut files, r, &upper);
        let before = lease.cursor();
        let error = PinOutcome::Unproven {
            cause: UnprovenCause::ProofMissing,
            reason: "missing lower".into(),
        };
        let result = files.select_lower(lease, &before, r, || {
            if mode == 0 {
                return Err(error.clone());
            }
            if mode == 1 {
                std::fs::write(&a.path, b"upper changed").unwrap()
            }
            Ok(lower(&other, &module))
        });
        upper.check(1, 1);
        match mode {
            0 => assert_eq!(result.unwrap_err(), Loss::Pin(error)),
            1 => assert_eq!(result.unwrap_err(), Loss::Changed),
            _ => {
                let lease = result.unwrap();
                let cursor = lease.cursor();
                other.check(1, 0);
                assert_eq!(
                    files
                        .select_lower(lease, &cursor, r, || panic!("third open"))
                        .unwrap_err(),
                    Loss::Selection
                );
            }
        }
        let count = usize::from(mode != 0);
        other.check(count, count);
        assert_eq!(
            (table.stats().admits, table.len()),
            (if mode == 2 { 2 } else { 1 }, 0)
        );
    }
}

#[test]
fn proof_must_start_at_the_retained_stamp() {
    use crate::discovery::identity::{SelectedFile, pin_selected_file};
    let (a, module, probe) = provider();
    let file = probe.open();
    let pin = pin_of(&file).unwrap();
    std::fs::write(&a.path, b"changed between validation and proof").unwrap();
    let selected = SelectedFile {
        file,
        pin,
        lower: None,
    };
    let result = pin_selected_file(
        &a.view,
        &module,
        selected,
        &|_| panic!("mapped proof after change"),
        &mut MountTableCache::default(),
        &mut CaptureWorkBudget::default(),
    );
    assert!(matches!(
        result,
        Err(PinOutcome::Unproven {
            cause: UnprovenCause::ChangedMidRead,
            ..
        })
    ));
    probe.check(1, 1);
}

#[test]
fn a_proof_wait_is_not_a_success_or_an_open_refusal() {
    use crate::discovery::scan::ScanLimits;
    let (a, module, probe) = provider();
    let r = request(&a, &module);
    let mut table = HandleTable::new(1);
    let mut files = batch(&mut table);
    let lease = start(&mut files, r, &probe);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: 1,
        total_bytes: 1,
    });
    let loss = finish(&mut files, lease, r, &module, &probe, &mut budget).unwrap_err();
    assert!(
        matches!(
            loss,
            Loss::Pin(PinOutcome::Wait {
                cause: WaitCause::IoCeiling,
                ..
            })
        ),
        "{loss:?}"
    );
    assert_eq!((table.stats().admits, table.len()), (1, 0));
    probe.check(1, 1);
}
