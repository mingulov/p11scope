//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A selected provider file has to survive a yield without a new open.

mod selection;

use super::data_windows::{Case, Load, Mode};
use super::{BracketFixture, CaptureWorkBudget, ScannedModule};
use crate::discovery::handle_table::pending::{Handoff, Lease, Loss, Request, ScanFiles};
use crate::discovery::handle_table::tests::mapped_proof_for;
use crate::discovery::handle_table::{AcquireOutcome, DeferredReason, Filing, HandleTable, Held};
use crate::discovery::identity::{
    MappedFile, PIN_BUDGET_STOP_DETAIL, PIN_RESERVE_STOP_DETAIL, PinOutcome, ProvedEntry,
    UnprovenCause, WaitCause, pin_of,
};
use crate::discovery::scan::LowerProof;
use crate::fd_budget::{FD_RESERVE, FdReserveTick};
use crate::process::{MountTableCache, ProcessView, ProcessViewId};
use std::cell::{Cell, RefCell};
use std::fs::File;
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Event {
    Open(RawFd),
    Closed(RawFd),
}

// A second, independently opened description observes an exclusive
// file lock. It stays held until the last reference to the original
// description is released. Neither a counter nor a reused fd suffices.
struct Probe {
    path: PathBuf,
    witness: File,
    live: Cell<Option<RawFd>>,
    events: RefCell<Vec<Event>>,
}

impl Probe {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            witness: File::open(path).unwrap(),
            live: Cell::new(None),
            events: RefCell::new(Vec::new()),
        }
    }

    fn open(&self) -> File {
        let file = File::open(&self.path).unwrap();
        file.try_lock().unwrap();
        let fd = file.as_raw_fd();
        assert_eq!(self.live.replace(Some(fd)), None);
        self.events.borrow_mut().push(Event::Open(fd));
        file
    }

    fn check(&self, opens: usize, closes: usize) {
        let busy = match self.witness.try_lock() {
            Ok(()) => {
                self.witness.unlock().unwrap();
                if let Some(fd) = self.live.take() {
                    self.events.borrow_mut().push(Event::Closed(fd));
                }
                false
            }
            Err(std::fs::TryLockError::WouldBlock) => true,
            Err(error) => panic!("checking the witness: {error:?}"),
        };
        let events = self.events.borrow();
        assert_eq!(busy, self.live.get().is_some(), "{events:?}");
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::Open(_)))
                .count(),
            opens,
            "{events:?}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::Closed(_)))
                .count(),
            closes,
            "{events:?}"
        );
    }
}

fn provider() -> (BracketFixture, ScannedModule, Probe) {
    let mut f = Case::new(8, Load::Ordinary, Mode::Read).fixture();
    let result = f.run(&mut CaptureWorkBudget::default()).unwrap();
    let [module] = result.modules() else {
        panic!("{:?}", result.skipped())
    };
    let probe = Probe::new(&f.path);
    (f, module.clone(), probe)
}

fn request<'a>(f: &'a BracketFixture, m: &'a ScannedModule) -> Request<'a> {
    Request {
        view: &f.view,
        key: m.key,
        path: &m.path,
        current: &|| true,
    }
}

fn batch(table: &mut HandleTable) -> ScanFiles<'_> {
    Filing::Acquire(table, DeferredReason::Live)
        .scan_files(None, 0)
        .unwrap()
}

fn start(files: &mut ScanFiles<'_>, req: Request<'_>, probe: &Probe) -> Lease {
    files.begin_pending(req, || Ok(probe.open())).unwrap()
}

fn mapped(m: &ScannedModule) -> MappedFile {
    MappedFile {
        identity: m.mapped_identity.unwrap(),
        fs_magic: Some(0xef53),
    }
}

// A successful close must hand the exact original open to the ordinary
// identity worker, and its result to the table's filing decision.
fn finish(
    files: &mut ScanFiles<'_>,
    lease: Lease,
    req: Request<'_>,
    module: &ScannedModule,
    probe: &Probe,
    budget: &mut CaptureWorkBudget,
) -> Result<Held, Loss> {
    let descriptor = probe.live.get().unwrap();
    let cursor = lease.cursor();
    let closed = files.close(lease, &cursor, req, |input| {
        assert_eq!(input.descriptor(), descriptor);
        assert_eq!(input.stamp(), pin_of(&probe.witness).unwrap());
        Ok(module)
    })?;
    let read = Cell::new(0);
    let before = crate::process::mountinfo_reads_for_test();
    let (meta, held) = files.promote(
        closed,
        req,
        &mut MountTableCache::default(),
        budget,
        &|file| {
            assert_eq!(file.as_raw_fd(), descriptor);
            read.set(read.get() + 1);
            Ok(mapped(module))
        },
    )?;
    assert_eq!(read.get(), 1);
    // A cold upper proof reads the target's table. A selected lower
    // file belongs to the observer's mount domain even when both
    // namespaces happen to describe identical files.
    assert_eq!(
        crate::process::mountinfo_reads_for_test() > before,
        module.pre_copy_up.is_none()
    );
    assert_eq!(held.handle.as_raw_fd(), descriptor);
    assert_eq!(meta.path, module.path);
    assert_eq!(meta.raw.key, module.key);
    assert_eq!(meta.pin, pin_of(&probe.witness).unwrap());
    assert_eq!(meta.mapped, Some(mapped(module)));
    assert_eq!(meta.pre_copy_up, module.pre_copy_up.is_some());
    assert_eq!(meta.sha256.len(), 64);
    Ok(held)
}

fn stop(cause: WaitCause, retry: bool) -> Loss {
    let detail = match cause {
        WaitCause::ReserveStop => PIN_RESERVE_STOP_DETAIL,
        WaitCause::BudgetStop => PIN_BUDGET_STOP_DETAIL,
        _ => unreachable!(),
    };
    Loss::Stop {
        cause,
        detail,
        retry,
    }
}

#[test]
fn pending_open_obeys_handle_and_fd_limits() {
    let (mut a, module, probe) = provider();
    let (b, other, next) = provider();
    let (_trusted_fixture, trusted, third) = provider();
    let mut limits = crate::discovery::scan::ScanLimits::default();
    limits.total_bytes -= 1;
    let mut budget = CaptureWorkBudget::new(limits);
    a.maps_reads = 0;
    a.run(&mut budget).unwrap();
    let before = budget.retained_counts().bytes;
    assert!(before > 0);
    let r = request(&a, &module);
    let s = request(&b, &other);
    let mut table = HandleTable::new(2);
    table.reserve_rows(1);
    assert!(!table.preopen_defers_pruned(&module.key));
    let parked = start(&mut batch(&mut table), r, &probe);
    probe.check(1, 0);
    assert_eq!((table.stats().len, table.stats().admits), (1, 1));
    assert!(table.preopen_defers(&module.key));
    assert!(table.learned_retry_waits(&module.key));
    assert_eq!(table.prune(usize::MAX).reaped, 0);

    // Repeating even the exact subject still needs a private row.
    for req in [r, s] {
        assert_eq!(
            batch(&mut table)
                .begin_pending(req, || Ok(next.open()))
                .unwrap_err(),
            stop(WaitCause::BudgetStop, true)
        );
    }
    assert_eq!(table.stats().defers, 2);
    next.check(0, 0);
    let cursor = parked.cursor();
    batch(&mut table).park(parked, r).unwrap();
    let proof = ProvedEntry::for_test(third.open(), trusted.key, "trusted", Some(mapped(&trusted)));
    let pin = table
        .acquire(proof.file, &proof.meta, DeferredReason::Trusted)
        .held("trusted room");
    third.check(1, 0);
    assert_eq!((table.len(), table.cap(), table.stats().admits), (2, 2, 2));
    table.release_rows(1);
    let carry = Handoff::take(table, &mut budget).unwrap();
    assert_eq!(budget.retained_counts().bytes, 0);
    probe.check(1, 0);
    let (mut table, mut fresh) = carry.install(|| true).unwrap();
    assert_eq!(fresh.retained_file_bytes_recount(), before);
    assert_eq!(fresh.limits(), limits);
    let a_lease = table.next_pending().unwrap();
    assert!(table.next_pending().is_none());
    let mut files = batch(&mut table);
    let resumed = files
        .resume(a_lease, &cursor, r, |input| {
            assert_eq!(input.descriptor(), probe.live.get().unwrap());
            Ok(())
        })
        .unwrap();
    let held = finish(&mut files, resumed, r, &module, &probe, &mut fresh).unwrap();
    assert_eq!(
        (table.len(), table.stats().admits, table.stats().shares),
        (2, 2, 0)
    );
    let retiring = held.handle.clone();
    drop(held);
    probe.check(1, 0);
    assert_eq!(table.prune(usize::MAX).reaped, 0);
    drop(retiring);
    probe.check(1, 1);
    // Admission prunes the dead row, without evicting the trusted one.
    let later = start(&mut batch(&mut table), s, &next);
    assert_eq!(
        (table.stats().prunes, table.stats().admits, table.len()),
        (1, 3, 2)
    );
    let held = finish(&mut batch(&mut table), later, s, &other, &next, &mut fresh).unwrap();
    next.check(1, 0);
    drop((held, pin));
    third.check(1, 1);
    next.check(1, 1);
    assert_eq!(table.prune(usize::MAX).reaped, 2);
    assert_eq!(table.len(), 0);

    // A pidfd debit, two local opens, a possible mount park and one
    // pending file. The next open would leave only FD_RESERVE - 1.
    let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
    a.view.grant_mount_table_parking(pool.reserver());
    for headroom in [4, 5, 6] {
        let p = Probe::new(&a.path);
        let q = Probe::new(&b.path);
        let mut tick = FdReserveTick::from_counts(7, 7 + FD_RESERVE + headroom);
        tick.note_opened();
        let mut table = HandleTable::new(10);
        let at_start = table.stats().admits;
        let mut pass = Filing::Acquire(&mut table, DeferredReason::Live)
            .scan_files(Some(&tick), 2)
            .unwrap();
        let first = pass.begin_pending(r, || Ok(p.open()));
        if headroom == 4 {
            assert_eq!(first.unwrap_err(), stop(WaitCause::ReserveStop, true));
            p.check(0, 0);
            assert_eq!(
                (table.len(), table.stats().admits, table.stats().defers),
                (0, 0, 0)
            );
            continue;
        }
        let first = first.unwrap();
        let second = pass.begin_pending(Request { view: &a.view, ..s }, || Ok(q.open()));
        if headroom == 5 {
            assert_eq!(second.unwrap_err(), stop(WaitCause::ReserveStop, true));
            q.check(0, 0);
        } else {
            drop(second.unwrap());
            q.check(1, 1);
        }
        pass.park(first, r).unwrap();
        tick.note_opened_n(table.stats().admits - at_start);
        assert_eq!(tick.opened_for_test(), headroom - 3);
        let carry = Handoff::take(table, &mut budget).unwrap();
        let (mut same, mut fresh) = carry.install(|| true).unwrap();
        let mut new_tick = FdReserveTick::from_counts(8, 8 + FD_RESERVE);
        let count = same.stats().admits;
        let paid = same.next_pending().unwrap();
        let mut pass = Filing::Acquire(&mut same, DeferredReason::Live)
            .scan_files(Some(&new_tick), 0)
            .unwrap();
        let paid = finish(&mut pass, paid, r, &module, &p, &mut fresh).unwrap();
        new_tick.note_opened_n(same.stats().admits - count);
        assert_eq!(new_tick.opened_for_test(), 0);
        drop(paid);
        p.check(1, 1);
    }
}

#[test]
fn refusal_retains_the_exact_unpaid_suffix_and_advances_a_follower() {
    let (a, module, first) = provider();
    let (b, other, second) = provider();
    let (c, last, third) = provider();
    let requests = [
        request(&a, &module),
        request(&b, &other),
        request(&c, &last),
    ];
    let [r, s, t] = requests;
    for (cap, sample, cause) in [
        (1, None, WaitCause::BudgetStop),
        (
            3,
            Some(FdReserveTick::from_counts(1, FD_RESERVE + 2)),
            WaitCause::ReserveStop,
        ),
    ] {
        let mut table = HandleTable::new(cap);
        let mut files = Filing::Acquire(&mut table, DeferredReason::Live)
            .scan_files(sample.as_ref(), 0)
            .unwrap();
        let probe = Probe::new(&a.path);
        let mut calls = 0;
        let unpaid = files
            .admit(&requests, |_| {
                calls += 1;
                Ok(probe.open())
            })
            .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(unpaid.loss, stop(cause, true));
        assert_eq!(
            unpaid.remaining.iter().map(|r| r.key).collect::<Vec<_>>(),
            [s.key, t.key]
        );
        assert_eq!(table.len(), 1);
        probe.check(1, 0);
        let owner = table.next_pending().unwrap();
        assert!(table.next_pending().is_none());
        drop(owner);
        probe.check(1, 1);
        assert_eq!(table.len(), 0);
    }
    let mut table = HandleTable::new(2);
    let mut files = batch(&mut table);
    let a_lease = start(&mut files, r, &first);
    let b_lease = start(&mut files, s, &second);
    files.park(a_lease, r).unwrap();
    files.park(b_lease, s).unwrap();
    let a_lease = table.next_pending().unwrap();
    batch(&mut table).park(a_lease, r).unwrap();
    let b_lease = table.next_pending().unwrap();
    let mut budget = CaptureWorkBudget::default();
    let held = finish(
        &mut batch(&mut table),
        b_lease,
        s,
        &other,
        &second,
        &mut budget,
    )
    .unwrap();
    assert_eq!(table.len(), 2);
    first.check(1, 0);
    drop(held);
    second.check(1, 1);
    let c_lease = start(&mut batch(&mut table), t, &third);
    let a_lease = table.next_pending().unwrap();
    assert!(table.next_pending().is_none());
    first.check(1, 0);
    drop((a_lease, c_lease));
    first.check(1, 1);
    third.check(1, 1);
    assert_eq!(table.len(), 0);
}

#[test]
fn one_shot_and_scratch_cannot_park_or_promise_a_retry() {
    let (a, module, probe) = provider();
    let r = request(&a, &module);
    for (cap, sample, cause) in [
        (0, None, WaitCause::BudgetStop),
        (
            1,
            Some(FdReserveTick::from_counts(1, FD_RESERVE + 1)),
            WaitCause::ReserveStop,
        ),
    ] {
        let mut table = HandleTable::new(cap);
        let mut files = Filing::Acquire(&mut table, DeferredReason::Inspect)
            .scan_files(sample.as_ref(), 0)
            .unwrap();
        assert_eq!(
            files.begin_pending(r, || Ok(probe.open())).unwrap_err(),
            stop(cause, false)
        );
        probe.check(0, 0);
    }
    let mut table = HandleTable::new(1);
    for reason in [
        DeferredReason::Trusted,
        DeferredReason::CountManifest,
        DeferredReason::CountManifestOneShot,
    ] {
        assert!(matches!(
            Filing::Acquire(&mut table, reason).scan_files(None, 0),
            Err(Loss::NotScan)
        ));
    }
    for filing in [Filing::Scratch, Filing::Untracked] {
        assert!(matches!(filing.scan_files(None, 0), Err(Loss::NotScan)));
    }
    let mut files = Filing::Acquire(&mut table, DeferredReason::Inspect)
        .scan_files(None, 0)
        .unwrap();
    let lease = start(&mut files, r, &probe);
    assert_eq!(files.park(lease, r), Err(Loss::OneShot));
    assert!(table.next_pending().is_none());
    probe.check(1, 1);
    assert_eq!(table.len(), 0);
}

#[test]
fn a_cancelling_row_keeps_its_seat_until_the_file_closes() {
    let (a, module, first) = provider();
    let (b, other, next) = provider();
    let mut table = HandleTable::new(1);
    let lease = start(&mut batch(&mut table), request(&a, &module), &first);
    let follower = request(&b, &other);
    // At this point revocation has begun but the original file is
    // still open. Probe admission in that exact interleaving.
    let mut visits = 0;
    lease.cancel_for_test(|| {
        visits += 1;
        first.check(1, 0);
        assert_eq!(table.len(), 1);
        assert_eq!(
            batch(&mut table)
                .begin_pending(follower, || Ok(next.open()))
                .unwrap_err(),
            stop(WaitCause::BudgetStop, true)
        );
        next.check(0, 0);
    });
    assert_eq!((visits, table.len(), table.stats().admits), (1, 0, 1));
    first.check(1, 1);
    let lease = start(&mut batch(&mut table), follower, &next);
    next.check(1, 0);
    drop(lease);
    next.check(1, 1);
    assert_eq!((table.len(), table.stats().admits), (0, 2));
}

#[test]
fn leases_cannot_cross_owners_reuse_or_a_dropped_handoff() {
    let (a, module, probe) = provider();
    let r = request(&a, &module);
    let mut owner = HandleTable::new(1);
    let mut other = HandleTable::new(1);
    let a_lease = start(&mut batch(&mut owner), r, &probe);
    let cursor = a_lease.cursor();
    let (_b, _module, twin) = provider();
    let wrong = start(&mut batch(&mut other), r, &twin);
    let fail = |_: crate::discovery::handle_table::pending::Input<'_>| -> Result<(), Loss> {
        panic!("stale borrow")
    };
    assert_eq!(
        batch(&mut other)
            .resume(wrong, &cursor, r, fail)
            .unwrap_err(),
        Loss::Stale
    );
    twin.check(1, 1);
    probe.check(1, 0);
    assert_eq!(
        batch(&mut other)
            .resume(a_lease, &cursor, r, fail)
            .unwrap_err(),
        Loss::Stale
    );
    probe.check(1, 1);
    let later = start(&mut batch(&mut owner), r, &probe);
    assert_eq!(
        batch(&mut owner)
            .resume(later, &cursor, r, fail)
            .unwrap_err(),
        Loss::Stale
    );
    probe.check(2, 2);
    for stage in 0..5 {
        let mut table = HandleTable::new(1);
        let probe = Probe::new(&a.path);
        let mut budget = CaptureWorkBudget::default();
        let lease = start(&mut batch(&mut table), r, &probe);
        match stage {
            0 => drop(lease),
            1 => {
                drop(table);
                probe.check(1, 1);
                drop(lease);
            }
            2 => {
                assert!(matches!(
                    Handoff::take(table, &mut budget),
                    Err(Loss::Unparked)
                ));
                probe.check(1, 1);
                drop(lease);
            }
            3 | 4 => {
                batch(&mut table).park(lease, r).unwrap();
                let handoff = Handoff::take(table, &mut budget).unwrap();
                probe.check(1, 0);
                if stage == 3 {
                    drop(handoff)
                } else {
                    assert!(matches!(handoff.install(|| false), Err(Loss::Cancelled)));
                }
            }
            _ => unreachable!(),
        }
        probe.check(1, 1);
    }
}

#[test]
fn changed_reservations_cannot_steal_a_seat_or_give_a_false_stop() {
    let (a, module, _) = provider();
    let r = request(&a, &module);
    for holds in 0..=2 {
        let probe = Probe::new(&a.path);
        let mut table = HandleTable::new(2);
        let lease = start(&mut batch(&mut table), r, &probe);
        table.reserve_rows(holds);
        let result = batch(&mut table).park(lease, r);
        if holds == 2 {
            assert_eq!(result, Err(Loss::LostReservation));
        } else {
            result.unwrap();
            probe.check(1, 0);
            drop(table.next_pending().unwrap());
        }
        probe.check(1, 1);
        assert_eq!(
            (table.scan_cap(), table.len(), table.stats().admits),
            (2 - holds, 0, 1)
        );
    }
}

#[test]
fn a_proved_resident_can_lend_at_capacity_but_a_pending_twin_cannot() {
    let (a, module, probe) = provider();
    let key = module.key;
    let mapped = Some(mapped_proof_for(key));
    let r = request(&a, &module);
    let mut table = HandleTable::new(1);
    let prove = |digest| ProvedEntry::for_test(File::open(&a.path).unwrap(), key, digest, mapped);
    let lease = start(&mut batch(&mut table), r, &probe);
    let twin = prove("same");
    assert!(matches!(
        table.acquire(twin.file, &twin.meta, DeferredReason::Live),
        AcquireOutcome::Deferred(DeferredReason::Live)
    ));
    probe.check(1, 0);
    drop(lease);
    probe.check(1, 1);
    let lender = prove("same");
    let held = table
        .acquire(lender.file, &lender.meta, DeferredReason::Live)
        .held("resident");
    assert!(!table.preopen_defers(&key));
    assert!(!table.learned_retry_waits(&key));
    assert_eq!(
        batch(&mut table)
            .begin_pending(r, || Ok(probe.open()))
            .unwrap_err(),
        stop(WaitCause::BudgetStop, true)
    );
    probe.check(1, 1);
    let different = prove("different");
    assert!(matches!(
        table.acquire(different.file, &different.meta, DeferredReason::Live),
        AcquireOutcome::Deferred(DeferredReason::Live)
    ));
    let twin = prove("same");
    let shared = table
        .acquire(twin.file, &twin.meta, DeferredReason::Live)
        .held("duplicate");
    assert!(held.handle.ptr_eq(&shared.handle));
    assert!(!shared.inserted);
    assert_eq!(
        (
            table.stats().admits,
            table.stats().defers,
            table.stats().shares,
            table.len()
        ),
        (2, 3, 1, 1)
    );
}

#[test]
fn the_handoff_preserves_the_inventory_policy_and_old_debits_are_not_repeated() {
    let mut budget =
        CaptureWorkBudget::for_inventory(super::inventory_limits(10000, 5000, 3, 100, 2, 1));
    let before = budget.policy();
    let (a, module, probe) = provider();
    let r = request(&a, &module);
    let mut table = HandleTable::new(1);
    let mut files = batch(&mut table);
    files.admit(&[r], |_| Ok(probe.open())).unwrap();
    let bundle = Handoff::take(table, &mut budget).unwrap();
    let (mut owner, fresh) = bundle.install(|| true).unwrap();
    assert_eq!(fresh.policy(), before);
    assert_eq!((owner.stats().admits, owner.len()), (1, 1));
    probe.check(1, 0);
    drop(owner.next_pending().unwrap());
    probe.check(1, 1);
    assert_eq!((owner.stats().admits, owner.len()), (1, 0));
}

#[test]
fn promotion_coalesces_only_after_the_full_lender_check() {
    let (a, module, _) = provider();
    let key = module.key;
    let r = request(&a, &module);
    let valid = mapped_proof_for(key);
    for change in 0..6 {
        let probe = Probe::new(&a.path);
        let mut table = HandleTable::new(2);
        let resident = ProvedEntry::for_test(File::open(&a.path).unwrap(), key, "a", Some(valid));
        let resident = table
            .acquire(resident.file, &resident.meta, DeferredReason::Live)
            .held("resident");
        let mut files = batch(&mut table);
        let lease = start(&mut files, r, &probe);
        let cursor = lease.cursor();
        let closed = files.close(lease, &cursor, r, |_| Ok(&module)).unwrap();
        probe.check(1, 0);
        let result = files.promote_fixture(closed, r, |file| {
            assert_eq!(file.as_raw_fd(), probe.live.get().unwrap());
            let mut proof = ProvedEntry::for_test(file, key, "a", Some(valid));
            match change {
                0 => {}
                1 => proof.meta.sha256 = "b".into(),
                2 => proof.meta.unique = false,
                3 => proof.meta.pin = pin_of(&a.mem).unwrap(),
                4 => std::fs::write(&a.path, b"changed after proof").unwrap(),
                _ => proof.meta.collapsed = true,
            }
            proof
        });
        if matches!(change, 3 | 4) {
            assert!(matches!(result, Err(Loss::Changed)));
        } else {
            let (_, held) = result.unwrap();
            assert_eq!(resident.handle.ptr_eq(&held.handle), change == 0);
            assert_eq!(held.inserted, change != 0);
            assert_eq!(table.len(), if change == 0 { 1 } else { 2 });
            probe.check(1, usize::from(change == 0));
            drop(held);
        }
        assert_eq!(
            (table.stats().admits, table.stats().shares),
            (2, u64::from(change == 0))
        );
        probe.check(1, 1);
    }
}

#[test]
fn generation_exhaustion_and_open_failure_leave_no_charge_or_old_lease() {
    let (a, module, probe) = provider();
    let (_lower, _, other) = provider();
    let r = request(&a, &module);
    let mut table = HandleTable::new(2);
    let mut files = Filing::Acquire(&mut table, DeferredReason::Learned)
        .scan_files(None, 0)
        .unwrap();
    let failed = PinOutcome::Unproven {
        cause: UnprovenCause::OpenFailed,
        reason: "open failed".into(),
    };
    assert_eq!(
        files.begin_pending(r, || Err(failed.clone())).unwrap_err(),
        Loss::Pin(failed)
    );
    files.at_last_generation();
    let lease = start(&mut files, r, &probe);
    let token = lease.cursor();
    assert_eq!(
        files.begin_pending(r, || Ok(other.open())).unwrap_err(),
        Loss::Exhausted
    );
    assert_eq!(
        files
            .select_lower(lease, &token, r, || Ok(LowerProof {
                file: other.open(),
                mapped: mapped(&module),
                candidate: 0
            }))
            .unwrap_err(),
        Loss::Exhausted
    );
    probe.check(1, 1);
    other.check(0, 0);
    assert_eq!((table.stats().admits, table.len()), (1, 0));
}

#[test]
fn same_subject_leases_do_not_authorize_each_other() {
    let (a, module, probe) = provider();
    let (_b, _, other) = provider();
    let r = request(&a, &module);
    for cross in [false, true] {
        let mut left = HandleTable::new(2);
        let mut right = HandleTable::new(1);
        let first = start(&mut batch(&mut left), r, &probe);
        let second = start(
            &mut batch(if cross { &mut right } else { &mut left }),
            r,
            &other,
        );
        let token = if cross {
            first.cursor()
        } else {
            second.cursor()
        };
        let result =
            batch(if cross { &mut right } else { &mut left })
                .resume(first, &token, r, |_| panic!("sibling read"));
        assert_eq!(result.unwrap_err(), Loss::Stale);
        let count = 1 + usize::from(cross);
        probe.check(count, count);
        other.check(count, count - 1);
        drop(second);
        other.check(count, count);
        assert_eq!((left.len(), right.len()), (0, 0));
    }
}

#[test]
fn stale_view_and_unaffordable_preflight_do_no_io() {
    let (f, module, probe) = provider();
    let mut table = HandleTable::new(1);
    let req = request(&f, &module);
    let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
    f.view.grant_mount_table_parking(pool.reserver());
    let sample = FdReserveTick::from_counts(1, FD_RESERVE + 100);
    let mut pass = Filing::Acquire(&mut table, DeferredReason::Live)
        .scan_files(Some(&sample), u64::MAX)
        .unwrap();
    assert_eq!(
        pass.begin_pending(req, || Ok(probe.open())).unwrap_err(),
        stop(WaitCause::ReserveStop, true)
    );
    probe.check(0, 0);
    let child = super::ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let view = ProcessView::open(ProcessViewId(72), child.pid()).unwrap();
    let stale = Request { view: &view, ..req };
    let mut files = batch(&mut table);
    let lease = start(&mut files, stale, &probe);
    drop(child);
    assert_eq!(files.park(lease, stale), Err(Loss::Stale));
    probe.check(1, 1);
    assert_eq!(
        files.begin_pending(stale, || Ok(probe.open())).unwrap_err(),
        Loss::Stale
    );
    probe.check(1, 1);
    assert_eq!((table.stats().admits, table.len()), (1, 0));
}

// Keep a seat already paid for under the current reservation. A new
// hold can first recover a dead resident. Only real pressure should
// revoke a continuation.
#[test]
fn existing_holds_and_dead_rows_do_not_revoke_an_admitted_open() {
    let (a, module, probe) = provider();
    let (_b, other, second) = provider();
    let r = request(&a, &module);
    for changed in [false, true] {
        let n = 1 + usize::from(changed);
        let mut table = HandleTable::new(2);
        if !changed {
            table.reserve_rows(1)
        }
        let lease = start(&mut batch(&mut table), r, &probe);
        let proof = ProvedEntry::for_test(second.open(), other.key, "b", None);
        let trusted = table
            .acquire(proof.file, &proof.meta, DeferredReason::Trusted)
            .held("trusted room");
        let mut owner = Some(trusted);
        if changed {
            drop(owner.take());
            table.reserve_rows(1);
        }
        batch(&mut table).park(lease, r).unwrap();
        assert_eq!(
            (table.scan_cap(), table.len(), table.stats().prunes),
            (1, 2 - usize::from(changed), u64::from(changed))
        );
        probe.check(n, n - 1);
        drop((table, owner));
        probe.check(n, n);
        second.check(n, n);
    }
}

#[test]
fn new_pass_admits_only_the_next_open_with_a_fresh_snapshot() {
    let (a, module, probe) = provider();
    let r = request(&a, &module);
    let mut table = HandleTable::new(1);
    drop(start(&mut batch(&mut table), r, &probe));
    probe.check(1, 1);
    let tick = FdReserveTick::from_counts(1, FD_RESERVE + 2);
    let mut pass = Filing::Acquire(&mut table, DeferredReason::Live)
        .scan_files(Some(&tick), 0)
        .unwrap();
    drop(start(&mut pass, r, &probe));
    probe.check(2, 2);
    assert_eq!(
        pass.begin_pending(r, || Ok(probe.open())).unwrap_err(),
        stop(WaitCause::ReserveStop, true)
    );
    assert_eq!((table.stats().admits, table.len()), (2, 0));
    probe.check(2, 2);
}

mod reads;

#[test]
fn every_attempt_settles_once() {
    reads::one_byte();
    reads::interruptions();
    reads::denials();
}

#[test]
fn zero_credit_finishes_only_exact_stable_eof() {
    reads::stable_eof();
}

#[test]
fn scan_pin_resumes_without_a_free_prefix_read() {
    reads::digest();
}

#[test]
fn scan_partial_cannot_advance_manifest() {
    reads::independent();
}

mod screens;

#[test]
fn failed_got_name_cannot_authorize_anchor() {
    screens::anchored();
}

#[test]
fn fallback_resumes_without_new_allowance() {
    screens::cut_fallback();
}

mod leased;

#[test]
fn pin_proof_does_not_read_the_file_again() {
    leased::completed_pin();
}

mod retention;
