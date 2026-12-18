//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Drive issue, the ordinary cgroup worker, apply and publication. Use an
//! empty membership file so only the fixture's own open and manifest file.

use super::tests::boxed_cgroup_coordinator;
use super::{
    Cell, CgroupCollection, CgroupWalkLimits, CgroupWalkState, CollectionControl,
    InventoryCoordinator, ScopedCollectionOutcome,
};
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::handle_table::{
    AcquireOutcome, DeferredReason, Filing, HandleTable, TableStats,
    pending::{CancelledRow, Cursor, Loss, Request},
};
use crate::discovery::identity::{ProvedEntry, WaitCause};
use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, files::Lane};
use crate::process::{ProcessView, ProcessViewId};
use p11scope_manifest::maps::{Device, ObjectKey};
use std::os::fd::AsRawFd;

type Owner = InventoryCoordinator<OsProcessSource>;

struct Subject {
    key: ObjectKey,
    file: tempfile::NamedTempFile,
    view: ProcessView,
    opens: Cell<usize>,
    fd: Cell<i32>,
}

impl Subject {
    fn new(inode: u64) -> Self {
        Self {
            key: ObjectKey {
                device: Device {
                    major: 0,
                    minor: 12,
                },
                inode,
            },
            file: tempfile::NamedTempFile::new().unwrap(),
            view: ProcessView::open(ProcessViewId(7), std::process::id()).unwrap(),
            opens: Cell::new(0),
            fd: Cell::new(-1),
        }
    }

    fn request(&self) -> Request<'_> {
        Request {
            view: &self.view,
            key: self.key,
            path: self.file.path().to_str().unwrap(),
            current: &|| true,
        }
    }

    fn park(&self, table: &mut HandleTable) -> Result<Cursor, Loss> {
        let mut files = Filing::Acquire(table, DeferredReason::Live).scan_files(None, 0)?;
        let lease = files.begin_pending(self.request(), || {
            let file = self.file.reopen().unwrap();
            file.try_lock().unwrap();
            self.fd.set(file.as_raw_fd());
            self.opens.set(self.opens.get() + 1);
            Ok(file)
        })?;
        let cursor = lease.cursor();
        files.park(lease, self.request())?;
        Ok(cursor)
    }

    fn check(&self, opens: usize, closes: usize) {
        let held = match self.file.as_file().try_lock() {
            Ok(()) => {
                self.file.as_file().unlock().unwrap();
                false
            }
            Err(std::fs::TryLockError::WouldBlock) => true,
            Err(error) => panic!("{error:?}"),
        };
        assert_eq!(
            (self.opens.get(), self.opens.get() - usize::from(held)),
            (opens, closes)
        );
    }
}

fn scene(parked: &[&Subject], demand: usize) -> (tempfile::TempDir, Box<Owner>, Vec<Cursor>) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), b"").unwrap();
    let mut coordinator = boxed_cgroup_coordinator(dir.path(), vec![]);
    let mut table = HandleTable::continuing(2);
    table.replace_count_demand(demand);
    let cursors = parked.iter().map(|a| a.park(&mut table).unwrap()).collect();
    coordinator.cgroup_files = Some(Lane::new(table, &coordinator.cgroup_fence));
    (dir, coordinator, cursors)
}

fn issue(
    c: &mut Owner,
    control: CollectionControl,
) -> impl FnOnce() -> CgroupCollection + Send + 'static {
    c.cgroup_collector(
        CgroupWalkState::default(),
        CgroupWalkLimits::default(),
        control,
        None,
        crate::scope::inventory_cgroup::CollectionProgress::new(),
    )
    .unwrap()
}

fn run(c: &mut Owner) -> CgroupCollection {
    let job = issue(c, CollectionControl::new(None));
    assert!(
        c.cgroup_files
            .as_ref()
            .unwrap()
            .inspect(|_, _| ())
            .is_none()
    );
    std::thread::spawn(job).join().unwrap()
}

fn publish(c: &mut Owner, pass: CgroupCollection) -> ScopedCollectionOutcome {
    c.apply_cgroup_collection(pass, crate::discovery::caller_registry::now_ns())
        .unwrap();
    c.commit_batch(false).unwrap();
    c.take_cgroup_completion().unwrap().outcome
}

fn table(pass: &mut CgroupCollection) -> &mut HandleTable {
    pass.files.as_mut().unwrap().table()
}

fn check(c: &Owner, count: usize, delta: TableStats, losses: &[CancelledRow]) {
    c.cgroup_files
        .as_ref()
        .unwrap()
        .inspect(|t, r| {
            assert_eq!(t.outstanding(), (0, count, 0));
            assert_eq!(t.scan_cap(), 2usize.saturating_sub(count));
            assert_eq!(t.len(), delta.len, "demand={count}, returned={r:?}");
            assert_eq!(r.delta, Some(delta));
            assert!(
                t.all_parked(),
                "only live tickets may stay in the ready queue"
            );
            assert_eq!(r.lost, losses);
            assert!(!r.dropped);
        })
        .unwrap();
}

fn stats(len: usize, admits: u64, prunes: u64, defers: u64) -> TableStats {
    TableStats {
        len,
        admits,
        shares: 0,
        defers,
        prunes,
    }
}

fn cancelled(a: &Subject, generation: u64, loss: Loss) -> CancelledRow {
    CancelledRow {
        generation,
        view: a.view.id(),
        key: a.key,
        loss,
    }
}

#[test]
fn collector_returns_only_current_leases() {
    let (_source, doc) = crate::inspect_system::tests::count_manifest_doc();
    let a = Subject::new(1);
    let b = Subject::new(2);
    let (_root, mut c, ids) = scene(&[&a], 1);
    c.set_manifests(vec![doc.clone()]);
    for n in 1..=3 {
        let mut ret = run(&mut c);
        assert_eq!(
            ret.files.as_ref().unwrap().diagnostic(),
            stats(2, 1, 0, 0).diagnostic_line(2)
        );
        let t = table(&mut ret);
        // The real trusted object was filed and the unmapped manifest
        // declined. Its dead row can be pruned, the hold still blocks B.
        assert_eq!(t.outstanding(), (0, 1, 0));
        assert_eq!(t.stats(), stats(2, n + 1, n - 1, n - 1));
        assert!(matches!(
            b.park(t),
            Err(Loss::Stop {
                cause: WaitCause::BudgetStop,
                retry: true,
                ..
            })
        ));
        let lease = t.next_pending().unwrap();
        let mut files = Filing::Acquire(t, DeferredReason::Live)
            .scan_files(None, 0)
            .unwrap();
        let lease = files
            .resume(lease, &ids[0], a.request(), |input| {
                assert_eq!(input.descriptor(), a.fd.get());
                Ok(())
            })
            .unwrap();
        files.park(lease, a.request()).unwrap();
        publish(&mut c, ret);
        check(&c, 1, stats(1, 1, 1, 1), &[]);
        a.check(1, 0);
        b.check(0, 0);
    }
    c.set_manifests(vec![]);
    let mut ret = run(&mut c);
    b.park(table(&mut ret)).unwrap();
    publish(&mut c, ret);
    check(&c, 0, stats(2, 1, 0, 0), &[]);
    b.check(1, 0);

    // Reconcile newest first and prove that the *original* A remains.
    c.set_manifests(vec![doc.clone()]);
    let mut ret = run(&mut c);
    b.check(1, 1);
    a.check(1, 0);
    let t = table(&mut ret);
    let lease = t.next_pending().unwrap();
    let mut files = Filing::Acquire(t, DeferredReason::Live)
        .scan_files(None, 0)
        .unwrap();
    let lease = files
        .resume(lease, &ids[0], a.request(), |_| Ok(()))
        .unwrap();
    files.park(lease, a.request()).unwrap();
    publish(&mut c, ret);
    check(
        &c,
        1,
        stats(2, 1, 0, 0),
        &[cancelled(&b, 4, Loss::LostReservation)],
    );

    c.set_manifests(vec![doc; 3]);
    let ret = run(&mut c);
    a.check(1, 1);
    publish(&mut c, ret);
    check(
        &c,
        3,
        // First prune the previous job's dead filing. The third
        // refusal reaps two more. Its row stays for the next job.
        stats(1, 3, 3, 0),
        &[cancelled(&a, 0, Loss::LostReservation)],
    );
    c.set_manifests(vec![]);
    let mut ret = run(&mut c);
    b.park(table(&mut ret)).unwrap();
    publish(&mut c, ret);
    check(&c, 0, stats(1, 1, 1, 0), &[]);
    b.check(2, 1);
    drop(c);
    b.check(2, 2);
}

#[test]
fn invalidation_before_return_or_reissue_revokes_the_original() {
    for timing in 0..3 {
        let a = Subject::new(7);
        let (_root, mut c, _) = scene(&[&a], 0);
        let job = issue(&mut c, CollectionControl::new(None));
        if timing == 0 {
            c.cgroup_fence.invalidate();
        }
        let ret = job();
        if timing == 1 {
            c.cgroup_fence.invalidate();
        }
        let outcome = publish(&mut c, ret);
        if timing == 2 {
            a.check(1, 0);
            c.cgroup_fence.invalidate();
            let ret = run(&mut c);
            assert_eq!(
                publish(&mut c, ret),
                ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete)
            );
        } else {
            assert_eq!(
                outcome,
                ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::GenerationChanged)
            );
        }
        check(
            &c,
            0,
            stats(0, 0, 0, 0),
            &[cancelled(&a, 0, Loss::Cancelled)],
        );
        a.check(1, 1);
    }
}

#[test]
fn a_discarded_worker_releases_its_loan_without_a_second_table() {
    for returned in [false, true] {
        let a = Subject::new(7);
        let (_root, mut c, _) = scene(&[&a], 0);
        let job = issue(&mut c, CollectionControl::new(None));
        assert!(matches!(
            c.cgroup_files
                .as_ref()
                .unwrap()
                .take(&c.cgroup_fence.issue()),
            Err(Loss::Busy)
        ));
        assert!(
            c.cgroup_collector(
                CgroupWalkState::default(),
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                crate::scope::inventory_cgroup::CollectionProgress::new()
            )
            .is_err()
        );
        a.check(1, 0);
        if returned {
            drop(job());
        } else {
            drop(job);
        }
        a.check(1, 1);
        c.cgroup_files
            .as_ref()
            .unwrap()
            .inspect(|t, r| {
                assert!(r.dropped);
                assert_eq!(r.lost, [cancelled(&a, 0, Loss::Cancelled)]);
                assert_eq!(t.stats(), stats(0, 1, 0, 0));
            })
            .unwrap();
        let ret = run(&mut c);
        assert_eq!(
            publish(&mut c, ret),
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete)
        );
        let ret = run(&mut c);
        assert_eq!(publish(&mut c, ret), ScopedCollectionOutcome::Complete);
    }
}

#[test]
fn equal_fence_and_row_numbers_never_transfer_authority() {
    let a = Subject::new(7);
    let b = Subject::new(7);
    let (_root, mut c, _) = scene(&[&a], 0);
    let (_other, mut d, _) = scene(&[&b], 0);
    assert!(matches!(
        c.cgroup_files
            .as_ref()
            .unwrap()
            .take(&d.cgroup_fence.issue()),
        Err(Loss::Stale)
    ));
    a.check(1, 0);
    let mut pass = run(&mut c);
    let mut other = run(&mut d);
    std::mem::swap(&mut pass.files, &mut other.files);
    assert_eq!(
        pass.return_files(c.cgroup_files.as_ref(), &c.cgroup_fence),
        Err(Loss::Stale)
    );
    b.check(1, 1);
    a.check(1, 0);
    assert_eq!(
        other.return_files(c.cgroup_files.as_ref(), &d.cgroup_fence),
        Err(Loss::Stale)
    );
    a.check(1, 1);
    // Present the original issuer with the right job but the wrong slot.
    let mut pass = run(&mut c);
    assert_eq!(
        pass.return_files(d.cgroup_files.as_ref(), &c.cgroup_fence),
        Err(Loss::Stale)
    );
    let mut pass = run(&mut c);
    assert_eq!(
        pass.return_files(c.cgroup_files.as_ref(), &d.cgroup_fence),
        Err(Loss::Stale)
    );
}

#[test]
fn cancellation_and_fence_exhaustion_veto_lenders_and_callbacks() {
    for mode in 0..4 {
        let a = Subject::new(1);
        let b = Subject::new(2);
        let (_root, mut c, ids) = scene(&[&a], 0);
        let control = CollectionControl::new(None);
        let mut ret = issue(&mut c, control.clone())();
        let t = table(&mut ret);
        let pin = || {
            ProvedEntry::for_test(
                b.file.reopen().unwrap(),
                b.key,
                "T",
                Some(crate::discovery::handle_table::tests::mapped_proof_for(
                    b.key,
                )),
            )
        };
        let trusted = pin();
        let hold = t
            .acquire(trusted.file, &trusted.meta, DeferredReason::Trusted)
            .held("T");
        match mode {
            0 => control.cancel(),
            1 => c.cgroup_fence.invalidate(),
            2 => {
                c.cgroup_fence.exhaust();
                c.cgroup_fence.invalidate()
            }
            _ => drop(c),
        }
        let other = pin();
        assert!(matches!(
            t.acquire(other.file, &other.meta, DeferredReason::Trusted),
            AcquireOutcome::Deferred(DeferredReason::Trusted)
        ));
        assert_eq!(b.park(t).unwrap_err(), Loss::Cancelled);
        let lease = t.next_pending().unwrap();
        let mut files = Filing::Acquire(t, DeferredReason::Live)
            .scan_files(None, 0)
            .unwrap();
        assert_eq!(
            files
                .resume(lease, &ids[0], a.request(), |_| panic!("cancelled read"))
                .unwrap_err(),
            Loss::Cancelled
        );
        a.check(1, 1);
        b.check(0, 0);
        assert_eq!(t.stats(), stats(1, 2, 0, 1));
        drop(hold);
    }
}

#[test]
fn a_job_change_inside_an_open_read_or_proof_is_a_veto() {
    for site in 0..4 {
        let a = Subject::new(1);
        let (_root, mut c, _) = scene(&[], 0);
        let mut ret = run(&mut c);
        let t = table(&mut ret);
        let mut files = Filing::Acquire(t, DeferredReason::Live)
            .scan_files(None, 0)
            .unwrap();
        let lease = files.begin_pending(a.request(), || {
            let file = a.file.reopen().unwrap();
            file.try_lock().unwrap();
            a.opens.set(1);
            if site == 0 {
                c.cgroup_fence.invalidate();
            }
            Ok(file)
        });
        if site == 0 {
            assert_eq!(lease.unwrap_err(), Loss::Cancelled);
        } else {
            let lease = lease.unwrap();
            let id = lease.cursor();
            let lease = files.resume(lease, &id, a.request(), |_| {
                if site == 1 {
                    c.cgroup_fence.invalidate();
                }
                Ok(())
            });
            if site == 1 {
                assert_eq!(lease.unwrap_err(), Loss::Cancelled);
            } else {
                let module = crate::discovery::scan::ScannedModule {
                    mapped_identity: None,
                    key_is_identity: false,
                    view: a.view.id(),
                    mount_namespace: a.view.mount_namespace(),
                    key: a.key,
                    double_loaded: false,
                    module_hint: None,
                    same_file_loads: 1,
                    pre_copy_up: None,
                    path: a.request().path.into(),
                    tables_scan_finished: false,
                    tables_decode_stopped: false,
                    table_decode_attempted: false,
                    decoder_abi: None,
                    exports: vec![],
                    tables: vec![],
                    interfaces: vec![],
                };
                let closed = files
                    .close(lease.unwrap(), &id, a.request(), |_| Ok(&module))
                    .unwrap();
                if site == 2 {
                    c.cgroup_fence.invalidate();
                }
                let calls = Cell::new(0);
                let result = files.promote_fixture(closed, a.request(), |file| {
                    calls.set(calls.get() + 1);
                    c.cgroup_fence.invalidate();
                    ProvedEntry::for_test(file, a.key, "A", None)
                });
                assert_eq!(result.err().unwrap(), Loss::Cancelled);
                assert_eq!(calls.get(), usize::from(site == 3));
            }
        }
        assert_eq!(t.stats(), stats(0, u64::from(site != 0), 0, 0));
        a.check(1, 1);
    }
}

#[test]
fn unparked_leases_and_an_exhausted_job_leave_no_authority() {
    let a = Subject::new(3);
    let (_root, mut c, _) = scene(&[&a], 0);
    c.cgroup_fence.last_job();
    let mut ret = run(&mut c);
    a.check(1, 0);
    let escaped = table(&mut ret).next_pending().unwrap();
    assert_eq!(
        publish(&mut c, ret),
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete)
    );
    check(
        &c,
        0,
        stats(0, 0, 0, 0),
        &[cancelled(&a, 0, Loss::Unparked)],
    );
    a.check(1, 1);
    let mut ret = run(&mut c);
    a.park(table(&mut ret)).unwrap();
    drop(escaped);
    a.check(2, 1);
    publish(&mut c, ret);
    c.cgroup_fence.invalidate();
    c.cgroup_fence.invalidate();
    for _ in 0..2 {
        let mut ret = run(&mut c);
        assert!(matches!(a.park(table(&mut ret)), Err(Loss::Cancelled)));
        assert_eq!(
            publish(&mut c, ret),
            ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::GenerationChanged)
        );
        a.check(2, 2);
    }
}

#[test]
fn a_frozen_cancel_is_distinct_from_cancellation_after_freeze() {
    for late in [false, true] {
        let a = Subject::new(1);
        let (_root, mut c, _) = scene(&[&a], 0);
        let stop = CollectionControl::new(None);
        let ret = issue(&mut c, stop.clone())();
        if late {
            ret.freeze_worker_return();
        }
        stop.cancel();
        if !late {
            ret.freeze_worker_return();
        }
        let outcome = publish(&mut c, ret);
        if late {
            assert_eq!(outcome, ScopedCollectionOutcome::Complete);
            check(&c, 0, stats(1, 0, 0, 0), &[]);
            a.check(1, 0);
        } else {
            assert!(matches!(outcome, ScopedCollectionOutcome::Cancelled(_)));
            check(
                &c,
                0,
                stats(0, 0, 0, 0),
                &[cancelled(&a, 0, Loss::Cancelled)],
            );
            a.check(1, 1);
        }
    }
}

#[test]
fn a_worker_from_another_owner_or_epoch_cannot_start_the_loan() {
    for alien in [false, true] {
        let a = Subject::new(1);
        let b = Subject::new(2);
        let (_root, c, _) = scene(&[&a], 0);
        let (_other, mut d, _) = scene(&[], 0);
        d.cgroup_files = None;
        let mut loan = c
            .cgroup_files
            .as_ref()
            .unwrap()
            .take(&c.cgroup_fence.issue())
            .unwrap();
        if !alien {
            c.cgroup_fence.invalidate();
            d.cgroup_fence = c.cgroup_fence.clone();
        }
        let work = issue(&mut d, CollectionControl::new(None))().work();
        let t = loan.for_work(&work);
        a.check(1, 1);
        assert!(t.next_pending().is_none());
        assert_eq!(b.park(t).unwrap_err(), Loss::Cancelled);
        b.check(0, 0);
    }
}

#[test]
fn an_escaped_cursor_does_not_evict_an_independent_parked_open() {
    let a = Subject::new(1);
    let b = Subject::new(2);
    let (_root, mut c, ids) = scene(&[&a, &b], 0);
    let mut ret = run(&mut c);
    let escaped = table(&mut ret).next_pending().unwrap();
    assert_eq!(
        publish(&mut c, ret),
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete)
    );
    check(
        &c,
        0,
        stats(1, 0, 0, 0),
        &[cancelled(&a, 0, Loss::Unparked)],
    );
    a.check(1, 1);
    b.check(1, 0);
    let mut ret = run(&mut c);
    let t = table(&mut ret);
    let lease = t.next_pending().unwrap();
    let mut files = Filing::Acquire(t, DeferredReason::Live)
        .scan_files(None, 0)
        .unwrap();
    assert_eq!(
        files
            .resume(escaped, &ids[0], a.request(), |_| panic!("lost open"))
            .unwrap_err(),
        Loss::Stale
    );
    let lease = files
        .resume(lease, &ids[1], b.request(), |input| {
            assert_eq!(input.descriptor(), b.fd.get());
            Ok(())
        })
        .unwrap();
    files.park(lease, b.request()).unwrap();
    assert_eq!(publish(&mut c, ret), ScopedCollectionOutcome::Complete);
    check(&c, 0, stats(1, 0, 0, 0), &[]);
    drop(c);
    b.check(1, 1);
}

#[test]
fn returning_a_cursor_to_the_back_does_not_make_it_the_newest_open() {
    let a = Subject::new(1);
    let b = Subject::new(2);
    let (_source, doc) = crate::inspect_system::tests::count_manifest_doc();
    let (_root, mut c, _) = scene(&[&a, &b], 0);
    let mut ret = run(&mut c);
    let t = table(&mut ret);
    let lease = t.next_pending().unwrap();
    Filing::Acquire(t, DeferredReason::Live)
        .scan_files(None, 0)
        .unwrap()
        .park(lease, a.request())
        .unwrap();
    assert_eq!(publish(&mut c, ret), ScopedCollectionOutcome::Complete);
    c.set_manifests(vec![doc]);
    let ret = run(&mut c);
    a.check(1, 0);
    b.check(1, 1);
    assert_eq!(
        publish(&mut c, ret),
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::ScanIncomplete)
    );
    check(
        &c,
        1,
        stats(2, 1, 0, 0),
        &[cancelled(&b, 1, Loss::LostReservation)],
    );
}

#[test]
fn shared_owners_debit_only_the_original_filing_in_each_pass() {
    let a = Subject::new(1);
    let (_root, mut c, _) = scene(&[], 0);
    let file = |t: &mut HandleTable| {
        let p = ProvedEntry::for_test(
            a.file.reopen().unwrap(),
            a.key,
            "A",
            Some(crate::discovery::handle_table::tests::mapped_proof_for(
                a.key,
            )),
        );
        t.acquire(p.file, &p.meta, DeferredReason::CountManifest)
            .held("count manifest")
    };
    let mut ret = run(&mut c);
    let original = file(table(&mut ret));
    for n in 0..3 {
        let t = table(&mut ret);
        t.reserve_manifest_rows(1);
        let shared = t.with_prearm_hold(2, file);
        assert!(original.handle.ptr_eq(&shared.handle));
        assert_eq!(t.outstanding(), (1, 0, 0));
        t.release_rows(1);
        drop(shared);
        assert_eq!(publish(&mut c, ret), ScopedCollectionOutcome::Complete);
        check(
            &c,
            0,
            TableStats {
                shares: 1,
                ..stats(1, u64::from(n == 0), 0, 0)
            },
            &[],
        );
        ret = run(&mut c);
    }
    drop(original);
    assert_eq!(publish(&mut c, ret), ScopedCollectionOutcome::Complete);
    check(&c, 0, stats(1, 0, 0, 0), &[]);
    let ret = run(&mut c);
    assert_eq!(publish(&mut c, ret), ScopedCollectionOutcome::Complete);
    check(&c, 0, stats(0, 0, 1, 0), &[]);
}

#[test]
fn the_worker_returns_the_partial_parser_and_its_charge_together() {
    use crate::discovery::handle_table::pending::input::ReadStep;
    use crate::discovery::scan::{
        IO_CEILING_REASON, InventoryWindowLimits, WindowId, file_input::Purpose,
    };
    use crate::process::metered_io::syscall_test;
    let a = Subject::new(1);
    std::fs::copy("/bin/sh", a.file.path()).unwrap();
    let (_dir, mut c, _) = scene(&[], 0);
    let mut previous = None;
    for part in 0..3 {
        let mut result = run(&mut c);
        let (table, budget) = result.file_inputs_for_test();
        let token = budget
            .begin_window_with_limits(
                WindowId::new(2),
                InventoryWindowLimits::new(13, 1000, 1, 1, 1).unwrap(),
                u64::MAX,
            )
            .unwrap();
        let scan = budget.checkpoint(token.clone()).unwrap();
        let req = a.request();
        let lease = table.next_pending();
        let mut files = Filing::Acquire(table, DeferredReason::Live)
            .scan_files(None, 0)
            .unwrap();
        syscall_test::trace_reads();
        let outcome = match previous.take() {
            None => {
                assert!(lease.is_none());
                files.begin_input(req, budget, Purpose::Raw, || {
                    let file = a.file.reopen().unwrap();
                    file.try_lock().unwrap();
                    a.opens.set(a.opens.get() + 1);
                    Ok(file)
                })
            }
            Some(cursor) => files.resume_input(lease.unwrap(), &cursor, req, budget, Purpose::Raw),
        };
        let ReadStep::Parked {
            reason,
            cursor,
            ledger,
        } = outcome.unwrap()
        else {
            panic!()
        };
        previous = Some(cursor);
        assert_eq!(reason, IO_CEILING_REASON);
        assert_eq!(syscall_test::take_reads(), [(part * 13, 13, Some(13))]);
        assert_eq!(ledger.moved, (part + 1) * 13);
        budget.finish_scan(scan).unwrap();
        let receipt = budget.finish_window(token).unwrap();
        assert_eq!((receipt.io_bytes(), receipt.work_units()), (13, 2));
        assert_eq!(publish(&mut c, result), ScopedCollectionOutcome::Complete);
        check(&c, 0, stats(1, u64::from(part == 0), 0, 0), &[]);
        a.check(1, 0);
    }
    drop(c);
    a.check(1, 1);
}
