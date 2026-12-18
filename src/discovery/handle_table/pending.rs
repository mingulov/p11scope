//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Custody from the first yieldable open through the closing selection.
//! The table owns the file. A single lease releases the reservation on
//! every exit. A copied cursor retains neither the lease nor the file.

mod collector;
pub(crate) mod input;
pub(crate) use collector::CancelledRow;
use input::Source;

use super::{
    AcquireOutcome, DeferredReason, EntryMeta, Filing, HandleTable, Held, MappedFile, ObjectKey,
    Pin, RowId, pin_of,
};
use crate::discovery::identity::{
    PIN_BUDGET_STOP_DETAIL, PIN_RESERVE_STOP_DETAIL, PinOutcome, ProvedEntry, SelectedFile,
    WaitCause, pin_selected_file,
};
use crate::discovery::scan::{
    CaptureWorkBudget, DiscoveryPolicy, LowerProof, RetainedFileFacts, ScanLimits, ScannedModule,
};
use crate::fd_budget::{FdReserveTick, library_handle_budget_exhausted, reserve_defers_next_open};
use crate::process::{MountNamespaceId, MountTableCache, ProcessView, ProcessViewId};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::sync::{Arc, Mutex, Weak};

pub(super) enum Seat {
    Fresh(DeferredReason),
    Paid(RowId),
}

impl HandleTable {
    /// One policy for a proved miss and a new private open. A private
    /// request cannot use the maps-key shortcut for sharing.
    pub(super) fn make_room(&mut self, reason: DeferredReason) -> bool {
        let limit = match reason {
            DeferredReason::Trusted
            | DeferredReason::CountManifest
            | DeferredReason::CountManifestOneShot => self.cap,
            _ => self.scan_cap(),
        };
        if library_handle_budget_exhausted(self.len(), limit) {
            self.prune(usize::MAX);
            if library_handle_budget_exhausted(self.len(), limit) {
                self.defers = self.defers.saturating_add(1);
                return false;
            }
        }
        true
    }

    /// Only opted-in lanes pay for the pending queue before the first open.
    pub(crate) fn continuing(cap: usize) -> Self {
        Self {
            pending: Some(Box::default()),
            ..Self::new(cap)
        }
    }

    pub(crate) fn next_pending(&mut self) -> Option<Lease> {
        self.pending.as_mut()?.ready.pop_front()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Loss {
    Stop {
        cause: WaitCause,
        detail: &'static str,
        retry: bool,
    },
    Pin(PinOutcome),
    NotScan,
    OneShot,
    Exhausted,
    Stale,
    Cancelled,
    LostReservation,
    Changed,
    Selection,
    Unparked,
    Busy,
    Input(p11scope_manifest::elf::file_build::Fault),
}

#[derive(Clone, Copy)]
pub(crate) struct Request<'a> {
    pub(crate) view: &'a ProcessView,
    pub(crate) key: ObjectKey,
    pub(crate) path: &'a str,
    pub(crate) current: &'a dyn Fn() -> bool,
}

impl Request<'_> {
    fn check(&self) -> Result<(), Loss> {
        if !(self.current)() {
            Err(Loss::Cancelled)
        } else if !self.view.still_the_same() {
            Err(Loss::Stale)
        } else {
            Ok(())
        }
    }
}

// A numeric view id is local to one capture. A fresh admission of
// the same pid is a different issuer, even with an equal local id.
#[derive(Debug, PartialEq, Eq)]
struct Issuer {
    id: ProcessViewId,
    admitted_ns: u64,
    namespace: MountNamespaceId,
}

impl From<&ProcessView> for Issuer {
    fn from(view: &ProcessView) -> Self {
        Self {
            id: view.id(),
            admitted_ns: view.admitted_ns(),
            namespace: view.mount_namespace(),
        }
    }
}

#[derive(Debug)]
struct Row {
    reason: DeferredReason,
    scan_cap: usize,
    issuer: Issuer,
    key: ObjectKey,
    path: String,
    source: Source,
}

impl Row {
    fn check(&self, req: Request<'_>) -> Result<(), Loss> {
        req.check()?;
        let selected = self.source.plain()?;
        if pin_of(&selected.file).ok() != Some(selected.pin) {
            return Err(Loss::Changed);
        }
        Ok(())
    }

    fn accepts(&self, module: &ScannedModule) -> bool {
        module.view == self.issuer.id
            && module.mount_namespace == self.issuer.namespace
            && module.key == self.key
            && module.path == self.path
            && match self.source.lower() {
                None => module.pre_copy_up.is_none(),
                Some((index, mapped)) => {
                    module.pre_copy_up == Some(index)
                        && module.mapped_identity == Some(mapped.identity)
                }
            }
    }
}

// Only bookkeeping holds the lock. No user callback, proof, file read
// or close runs while it is held. An Arc<Row> lives only during a call
// borrowing the table exclusively. A lease may be dropped independently.
// A closing slot stays occupied while the file is dropped outside
// the lock. A concurrent admission cannot spend that seat early.
type Live = Mutex<BTreeMap<RowId, Option<Arc<Row>>>>;

#[derive(Debug, Default)]
pub(super) struct PendingRows {
    live: Arc<Live>,
    job: Option<collector::Current>,
    ready: VecDeque<Lease>,
}

impl PendingRows {
    fn release(owner: &Live, id: RowId, close: impl FnOnce(Arc<Row>)) {
        let row = owner.lock().unwrap().get_mut(&id).and_then(Option::take);
        if let Some(row) = row {
            close(row);
            owner.lock().unwrap().remove(&id);
        }
    }

    pub(super) fn len(&self) -> usize {
        self.live.lock().unwrap().len()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Cursor {
    owner: Weak<Live>,
    generation: RowId,
}

#[derive(Debug)]
#[must_use]
pub(crate) struct Lease(Cursor);

impl Lease {
    pub(crate) fn cursor(&self) -> Cursor {
        self.0.clone()
    }

    fn release_with(&self, close: impl FnOnce(Arc<Row>)) {
        if let Some(owner) = self.0.owner.upgrade() {
            let id = self.0.generation;
            PendingRows::release(&owner, id, close);
        }
    }

    #[cfg(test)]
    pub(crate) fn cancel_for_test(self, before_close: impl FnOnce()) {
        self.release_with(|row| {
            before_close();
            drop(row);
        });
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.release_with(drop);
    }
}

/// The only loan supplied to a reader. No file cloning or cursor-owned
/// file. The metered reader will borrow through this input.
pub(crate) struct Input<'a>(&'a SelectedFile);

impl Input<'_> {
    pub(crate) fn stamp(&self) -> Pin {
        self.0.pin
    }

    #[cfg(test)]
    pub(crate) fn descriptor(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.0.file.as_raw_fd()
    }
}

pub(crate) struct Closed<'a> {
    lease: Lease,
    module: &'a ScannedModule,
    inspection: Option<Box<crate::discovery::scan::file_input::Inspection>>,
}

pub(crate) struct Unpaid<'a> {
    pub(crate) remaining: &'a [Request<'a>],
    pub(crate) loss: Loss,
}

impl std::fmt::Debug for Unpaid<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("Unpaid")
            .field("count", &self.remaining.len())
            .field("loss", &self.loss)
            .finish()
    }
}

pub(crate) struct ScanFiles<'a> {
    table: &'a mut HandleTable,
    reason: DeferredReason,
    sample: Option<&'a FdReserveTick>,
    local: u64,
    start_admits: u64,
}

impl<'a> Filing<'a> {
    /// Borrow the lane for one scan. The tick owner debits the change
    /// in admits once, just as for synchronous acquisitions.
    pub(crate) fn scan_files(
        self,
        sample: Option<&'a FdReserveTick>,
        local: u64,
    ) -> Result<ScanFiles<'a>, Loss> {
        match self {
            Filing::Acquire(
                table,
                reason @ (DeferredReason::Initial
                | DeferredReason::Live
                | DeferredReason::Learned
                | DeferredReason::Inspect),
            ) => {
                let start_admits = table.admits;
                Ok(ScanFiles {
                    table,
                    reason,
                    sample,
                    local,
                    start_admits,
                })
            }
            _ => Err(Loss::NotScan),
        }
    }
}

impl ScanFiles<'_> {
    fn stop(&self, cause: WaitCause, detail: &'static str) -> Loss {
        Loss::Stop {
            cause,
            detail,
            retry: self.reason != DeferredReason::Inspect,
        }
    }

    fn check_fd(&self, req: Request<'_>) -> Result<(), Loss> {
        let opens = self
            .local
            .saturating_add(self.table.admits - self.start_admits)
            .saturating_add(u64::from(req.view.mount_table_parking_granted()));
        if reserve_defers_next_open(self.sample, opens) {
            return Err(self.stop(WaitCause::ReserveStop, PIN_RESERVE_STOP_DETAIL));
        }
        Ok(())
    }

    fn insert(
        &mut self,
        generation: RowId,
        req: Request<'_>,
        file: File,
        lower: Option<(u32, MappedFile)>,
    ) -> Result<Lease, Loss> {
        self.table.check_job()?;
        req.check()?;
        let pin = pin_of(&file).map_err(|_| Loss::Changed)?;
        self.store(
            generation,
            req,
            Source::Plain(SelectedFile { file, pin, lower }),
        )
    }

    fn store(
        &mut self,
        generation: RowId,
        req: Request<'_>,
        source: Source,
    ) -> Result<Lease, Loss> {
        let row = Row {
            reason: self.reason,
            scan_cap: self.table.scan_cap(),
            issuer: req.view.into(),
            key: req.key,
            path: req.path.to_owned(),
            source,
        };
        let pool = self.table.pending.get_or_insert_with(Default::default);
        pool.live
            .lock()
            .unwrap()
            .insert(generation, Some(Arc::new(row)));
        self.table.admits = self.table.admits.saturating_add(1);
        Ok(Lease(Cursor {
            owner: Arc::downgrade(&pool.live),
            generation,
        }))
    }

    fn reserve(&mut self, req: Request<'_>) -> Result<RowId, Loss> {
        self.table.check_job()?;
        req.check()?;
        self.check_fd(req)?;
        if !self.table.make_room(self.reason) {
            return Err(self.stop(WaitCause::BudgetStop, PIN_BUDGET_STOP_DETAIL));
        }
        self.table.try_row().ok_or(Loss::Exhausted)
    }

    pub(crate) fn begin_pending(
        &mut self,
        req: Request<'_>,
        open: impl FnOnce() -> Result<File, PinOutcome>,
    ) -> Result<Lease, Loss> {
        let id = self.reserve(req)?;
        let file = open().map_err(Loss::Pin)?;
        self.insert(id, req, file, None)
    }

    /// The caller retains the failed request and every request after it.
    pub(crate) fn admit<'r>(
        &mut self,
        requests: &'r [Request<'r>],
        mut open: impl FnMut(Request<'r>) -> Result<File, PinOutcome>,
    ) -> Result<(), Unpaid<'r>> {
        for (index, &req) in requests.iter().enumerate() {
            self.begin_pending(req, || open(req))
                .and_then(|lease| self.park(lease, req))
                .map_err(|loss| Unpaid {
                    remaining: &requests[index..],
                    loss,
                })?;
        }
        Ok(())
    }

    fn scoped(
        &mut self,
        lease: &Lease,
        cursor: &Cursor,
        req: Request<'_>,
    ) -> Result<Arc<Row>, Loss> {
        self.table.check_job()?;
        let pool = self.table.pending.as_ref().ok_or(Loss::Stale)?;
        if lease.0.generation != cursor.generation
            || !lease.0.owner.ptr_eq(&cursor.owner)
            || !lease.0.owner.ptr_eq(&Arc::downgrade(&pool.live))
        {
            return Err(Loss::Stale);
        }
        let row = pool
            .live
            .lock()
            .unwrap()
            .get(&cursor.generation)
            .and_then(Option::as_ref)
            .cloned()
            .ok_or(Loss::Stale)?;
        if row.reason != self.reason
            || row.issuer != Issuer::from(req.view)
            || row.key != req.key
            || row.path != req.path
        {
            return Err(Loss::Stale);
        }
        let limit = self.table.scan_cap();
        if limit < row.scan_cap && self.table.len() > limit {
            self.table.prune(usize::MAX);
            if self.table.len() > limit {
                return Err(Loss::LostReservation);
            }
        }
        Ok(row)
    }

    fn checked(
        &mut self,
        lease: &Lease,
        cursor: &Cursor,
        req: Request<'_>,
    ) -> Result<Arc<Row>, Loss> {
        let row = self.scoped(lease, cursor, req)?;
        row.check(req)?;
        Ok(row)
    }

    pub(crate) fn park(&mut self, lease: Lease, req: Request<'_>) -> Result<(), Loss> {
        self.checked(&lease, &lease.0, req)?;
        self.queue(lease)
    }

    fn queue(&mut self, lease: Lease) -> Result<(), Loss> {
        if self.reason == DeferredReason::Inspect {
            return Err(Loss::OneShot);
        }
        self.table.pending.as_mut().unwrap().ready.push_back(lease);
        Ok(())
    }

    /// A cut always revalidates the open on both sides of the borrow.
    fn borrow<T>(
        &mut self,
        lease: &Lease,
        cursor: &Cursor,
        req: Request<'_>,
        read: impl FnOnce(Input<'_>) -> Result<T, Loss>,
    ) -> Result<(Arc<Row>, T), Loss> {
        let row = self.checked(lease, cursor, req)?;
        let value = read(Input(row.source.plain()?))?;
        self.table.check_job()?;
        row.check(req)?;
        Ok((row, value))
    }

    pub(crate) fn resume(
        &mut self,
        lease: Lease,
        cursor: &Cursor,
        req: Request<'_>,
        step: impl FnOnce(Input<'_>) -> Result<(), Loss>,
    ) -> Result<Lease, Loss> {
        self.borrow(&lease, cursor, req, step)?;
        Ok(lease)
    }

    /// A second file that must also survive a yield needs another
    /// begin_pending. A winner can replace the upper in its paid seat.
    pub(crate) fn select_lower(
        &mut self,
        lease: Lease,
        cursor: &Cursor,
        req: Request<'_>,
        select: impl FnOnce() -> Result<LowerProof, PinOutcome>,
    ) -> Result<Lease, Loss> {
        let row = self.checked(&lease, cursor, req)?;
        if row.source.lower().is_some() {
            return Err(Loss::Selection);
        }
        self.check_fd(req)?;
        let id = self.table.try_row().ok_or(Loss::Exhausted)?;
        let winner = select().map_err(Loss::Pin)?;
        row.check(req)?;
        drop(row);
        drop(lease);
        self.insert(
            id,
            req,
            winner.file,
            Some((winner.candidate, winner.mapped)),
        )
    }

    pub(crate) fn close<'a>(
        &mut self,
        lease: Lease,
        cursor: &Cursor,
        req: Request<'_>,
        decide: impl FnOnce(Input<'_>) -> Result<&'a ScannedModule, Loss>,
    ) -> Result<Closed<'a>, Loss> {
        let (row, module) = self.borrow(&lease, cursor, req, decide)?;
        if !row.accepts(module) {
            return Err(Loss::Selection);
        }
        Ok(Closed {
            lease,
            module,
            inspection: None,
        })
    }

    pub(crate) fn promote(
        &mut self,
        closed: Closed<'_>,
        req: Request<'_>,
        mounts: &mut MountTableCache,
        budget: &mut CaptureWorkBudget,
        #[cfg(test)] mapped: &dyn Fn(&File) -> Result<MappedFile, String>,
    ) -> Result<(EntryMeta, Held), Loss> {
        #[cfg(not(test))]
        let mapped = &crate::discovery::identity::self_mapped_file;
        if closed.inspection.is_some() {
            return self.promote_input(closed, req, mounts, budget, mapped);
        }
        self.promote_with(closed, req, |file, module| {
            pin_selected_file(req.view, module, file, mapped, mounts, budget)
        })
    }

    fn promote_with(
        &mut self,
        closed: Closed<'_>,
        req: Request<'_>,
        prove: impl FnOnce(SelectedFile, &ScannedModule) -> Result<ProvedEntry, PinOutcome>,
    ) -> Result<(EntryMeta, Held), Loss> {
        let Closed { lease, module, .. } = closed;
        let row = self.checked(&lease, &lease.0, req)?;
        let id = lease.0.generation;
        // The exclusive table loan reserves this seat through proof.
        // Removal consumes the winner. No other request can enter here.
        drop(lease);
        let row = Arc::into_inner(row).ok_or(Loss::Stale)?;
        let Source::Plain(selected) = row.source else {
            return Err(Loss::Selection);
        };
        let stamp = selected.pin;
        let ProvedEntry { file, meta } = prove(selected, module).map_err(Loss::Pin)?;
        self.table.check_job()?;
        req.check()?;
        if stamp != meta.pin || pin_of(&file).ok() != Some(stamp) {
            return Err(Loss::Changed);
        }
        self.file_paid(id, file, meta)
    }

    fn file_paid(
        &mut self,
        id: RowId,
        file: File,
        meta: EntryMeta,
    ) -> Result<(EntryMeta, Held), Loss> {
        match self
            .table
            .file_or_defer(Arc::new(file), &meta, Seat::Paid(id))
        {
            AcquireOutcome::Held(held) => Ok((meta, held)),
            AcquireOutcome::Deferred(_) => Err(Loss::LostReservation),
        }
    }
}

/// The table, its ready leases and the retained cursor store travel
/// together. A fresh pass inherits the same policy and ceilings.
pub(crate) struct Handoff {
    table: HandleTable,
    facts: RetainedFileFacts,
    policy: DiscoveryPolicy,
    limits: ScanLimits,
}

impl Handoff {
    pub(crate) fn take(table: HandleTable, budget: &mut CaptureWorkBudget) -> Result<Self, Loss> {
        if !table.all_parked() {
            return Err(Loss::Unparked);
        }
        Ok(Self {
            table,
            policy: budget.policy(),
            limits: budget.limits(),
            facts: budget.take_retained_file_facts(),
        })
    }

    pub(crate) fn install(
        self,
        current: impl FnOnce() -> bool,
    ) -> Result<(HandleTable, CaptureWorkBudget), Loss> {
        if !current() {
            return Err(Loss::Cancelled);
        }
        let budget = match self.policy {
            DiscoveryPolicy::DetailedLegacy => CaptureWorkBudget::new(self.limits),
            DiscoveryPolicy::Inventory(limits) => CaptureWorkBudget::for_inventory(limits),
        };
        Ok((self.table, budget.with_retained_file_facts(self.facts)))
    }
}

// Separate the handoff contract from host-specific filesystem support.
// Use the normal filing core with the fixture's scripted uniqueness.
#[cfg(test)]
impl ScanFiles<'_> {
    pub(crate) fn promote_fixture(
        &mut self,
        closed: Closed<'_>,
        req: Request<'_>,
        prove: impl FnOnce(File) -> ProvedEntry,
    ) -> Result<(EntryMeta, Held), Loss> {
        self.promote_with(closed, req, |selected, _| Ok(prove(selected.file)))
    }

    pub(crate) fn at_last_generation(&mut self) {
        self.table.next_row = RowId::MAX - 2;
    }
}
