//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A coordinator has one optional slot. Its absence during a loan is
//! observable. Dropping the worker cancels its pending files and returns
//! the original table, including the weak index of still-live pins.

use super::{CgroupCollection, CgroupFence, CgroupJobFence, HandleTable, SharedCollectionWork};
use crate::discovery::handle_table::{
    TableStats,
    pending::{CancelledRow, Loss},
};
use std::sync::{Arc, Mutex, Weak};

type Slot = Mutex<Option<Box<Carry>>>;

pub(crate) struct Lane {
    slot: Arc<Slot>,
    issuer: CgroupFence,
}

struct Carry {
    table: HandleTable,
    previous: Option<CgroupJobFence>,
    report: Return,
}

#[derive(Debug, Default)]
pub(crate) struct Return {
    pub(crate) delta: Option<TableStats>,
    pub(crate) lost: Vec<CancelledRow>,
    pub(crate) dropped: bool,
}

pub(crate) struct Loan {
    owner: Weak<Slot>,
    job: CgroupJobFence,
    began: Option<Weak<std::sync::atomic::AtomicBool>>,
    before: TableStats,
    carry: Option<Box<Carry>>,
}

impl Lane {
    // Activation belongs to the coordinated switch of scan and publication.
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn new(table: HandleTable, issuer: &CgroupFence) -> Self {
        let carry = Carry {
            table,
            previous: None,
            report: Return::default(),
        };
        Self {
            slot: Arc::new(Mutex::new(Some(Box::new(carry)))),
            issuer: issuer.clone(),
        }
    }

    pub(crate) fn take(&self, job: &CgroupJobFence) -> Result<Loan, Loss> {
        if !job.issued_by(&self.issuer) {
            return Err(Loss::Stale);
        }
        let mut carry = self.slot.lock().unwrap().take().ok_or(Loss::Busy)?;
        let before = carry.table.stats();
        carry.report = Return {
            dropped: carry.report.dropped,
            ..Return::default()
        };
        if let Some(previous) = carry.previous.take()
            && !previous.current()
        {
            carry.table.end_job(false, &mut carry.report.lost);
        }
        Ok(Loan {
            owner: Arc::downgrade(&self.slot),
            began: None,
            job: job.clone(),
            before,
            carry: Some(carry),
        })
    }

    #[cfg(test)]
    pub(crate) fn inspect<T>(&self, inspect: impl FnOnce(&HandleTable, &Return) -> T) -> Option<T> {
        let guard = self.slot.lock().unwrap();
        guard
            .as_ref()
            .map(|carry| inspect(&carry.table, &carry.report))
    }
}

impl Loan {
    pub(super) fn begin(
        &mut self,
        work: &SharedCollectionWork,
        paths: &[super::PathBuf],
        budget: &super::CaptureWorkBudget,
    ) -> &mut HandleTable {
        let carry = self.carry.as_mut().expect("unreturned loan");
        let work = work.clone();
        let owner = self.owner.clone();
        // The worker has a unique shared return marker, even when two
        // jobs are issued in the same epoch. The marker is never reused.
        self.began = Some(Arc::downgrade(&work.returned));
        let issued = self.job.issued_by(&work.fence.owner) && self.job.issued == work.fence.issued;
        carry.table.bind_job(move || {
            issued
                && owner.strong_count() != 0
                && work.fence.current()
                && work.control().check().is_ok()
                && !matches!(
                    *work.stopped.lock().unwrap(),
                    Some(super::CollectionOutcome::Cancelled(_))
                )
        });
        if carry.table.check_job().is_err() {
            carry.table.cancel_parked(&mut carry.report.lost);
        }
        let previous_cap = carry.table.scan_cap();
        super::reserve_count_manifest_rows(&mut carry.table, paths, budget);
        carry
            .table
            .reconcile_demand(previous_cap, &mut carry.report.lost);
        &mut carry.table
    }

    fn put_back(&mut self, dropped: bool) -> bool {
        let Some(mut carry) = self.carry.take() else {
            return false;
        };
        let Some(owner) = self.owner.upgrade() else {
            return false;
        };
        let current = !dropped && carry.table.check_job().is_ok();
        carry.table.end_job(current, &mut carry.report.lost);
        carry.previous = Some(self.job.clone());
        carry.report.dropped = dropped;
        carry.report.delta = Some(self.delta(&carry.table));
        let complete = current && carry.report.lost.is_empty();
        *owner.lock().unwrap() = Some(carry);
        complete
    }

    fn delta(&self, table: &HandleTable) -> TableStats {
        let now = table.stats();
        TableStats {
            admits: now.admits - self.before.admits,
            shares: now.shares - self.before.shares,
            defers: now.defers - self.before.defers,
            prunes: now.prunes - self.before.prunes,
            len: now.len,
        }
    }

    pub(crate) fn diagnostic(&self) -> String {
        let table = &self.carry.as_ref().unwrap().table;
        self.delta(table).diagnostic_line(table.cap())
    }

    #[cfg(test)]
    pub(crate) fn table(&mut self) -> &mut HandleTable {
        &mut self.carry.as_mut().unwrap().table
    }
}

impl Drop for Loan {
    fn drop(&mut self) {
        self.put_back(true);
    }
}

impl CgroupCollection {
    pub(crate) fn return_files(
        &mut self,
        lane: Option<&Lane>,
        fence: &CgroupFence,
    ) -> Result<(), Loss> {
        match (lane, self.files.take()) {
            (None, None) => Ok(()),
            (Some(lane), Some(mut loan))
                if loan.owner.ptr_eq(&Arc::downgrade(&lane.slot))
                    && self.issued_by(fence)
                    && loan.began.as_ref().is_some_and(|ticket| {
                        ticket.ptr_eq(&Arc::downgrade(&self.work.returned))
                    }) =>
            {
                let had_drop = loan.carry.as_ref().unwrap().report.dropped;
                if !loan.put_back(false) || had_drop {
                    self.preparation_incomplete();
                }
                Ok(())
            }
            _ => Err(Loss::Stale),
        }
    }
}

#[cfg(test)]
impl CgroupFence {
    pub(crate) fn last_job(&self) {
        self.0
            .store(u64::MAX - 1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
impl Loan {
    pub(crate) fn for_work(&mut self, work: &SharedCollectionWork) -> &mut HandleTable {
        self.begin(work, &[], &Default::default())
    }
}

#[cfg(test)]
impl CgroupCollection {
    pub(crate) fn file_inputs_for_test(
        &mut self,
    ) -> (&mut HandleTable, &mut super::CaptureWorkBudget) {
        (
            self.files.as_mut().unwrap().table(),
            &mut self.collection.as_mut().unwrap().budget,
        )
    }
}
