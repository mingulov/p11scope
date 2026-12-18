//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Only a worker in the issuing lane may lend or finish an open.
//! Keep the job predicate independent of the collector's scope type.

use super::{HandleTable, Loss, ObjectKey, PendingRows, ProcessViewId, RowId};
use std::collections::BTreeSet;
use std::fmt;

pub(super) struct Current(Box<dyn Fn() -> bool + Send + Sync>);

impl fmt::Debug for Current {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("Current")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CancelledRow {
    pub(crate) generation: RowId,
    pub(crate) view: ProcessViewId,
    pub(crate) key: ObjectKey,
    pub(crate) loss: Loss,
}

impl HandleTable {
    pub(crate) fn bind_job(&mut self, current: impl Fn() -> bool + Send + Sync + 'static) {
        self.pending.get_or_insert_with(Default::default).job = Some(Current(Box::new(current)));
    }

    pub(crate) fn check_job(&self) -> Result<(), Loss> {
        if let Some(check) = self.pending.as_ref().and_then(|pool| pool.job.as_ref())
            && !(check.0)()
        {
            return Err(Loss::Cancelled);
        }
        Ok(())
    }

    pub(crate) fn all_parked(&self) -> bool {
        self.pending
            .as_ref()
            .is_none_or(|pool| pool.len() == pool.ready.len())
    }

    /// Keep the oldest reservations on a change of trusted inputs.
    /// A hold already in place cannot invalidate its own scan.
    pub(crate) fn reconcile_demand(&mut self, before: usize, lost: &mut Vec<CancelledRow>) {
        self.prune(usize::MAX);
        let now = self.scan_cap();
        if now < before {
            self.cancel_newest(
                self.len().saturating_sub(now),
                || Loss::LostReservation,
                lost,
            );
        }
    }

    pub(crate) fn end_job(&mut self, accepted: bool, lost: &mut Vec<CancelledRow>) {
        if let Some(pool) = &mut self.pending {
            pool.job = None;
            if pool.len() != pool.ready.len() {
                // Refuse only the missing leases. A release in progress
                // keeps its closing seat until the underlying file drops.
                let parked: BTreeSet<_> =
                    pool.ready.iter().map(|lease| lease.0.generation).collect();
                pool.cancel(
                    usize::MAX,
                    |id| !parked.contains(&id),
                    || Loss::Unparked,
                    lost,
                );
            }
            if !accepted {
                self.cancel_parked(lost);
            }
        }
    }

    pub(crate) fn cancel_parked(&mut self, lost: &mut Vec<CancelledRow>) {
        self.cancel_newest(usize::MAX, || Loss::Cancelled, lost);
    }

    fn cancel_newest(&mut self, count: usize, cause: fn() -> Loss, lost: &mut Vec<CancelledRow>) {
        if let Some(pool) = &mut self.pending {
            pool.cancel(count, |_| true, cause, lost);
        }
    }
}

impl PendingRows {
    fn cancel(
        &mut self,
        count: usize,
        include: impl Fn(RowId) -> bool,
        cause: fn() -> Loss,
        lost: &mut Vec<CancelledRow>,
    ) {
        // Oldest means admission order. A resumed lease may be at
        // either end of the ready queue. Never close under the lock.
        let victims: BTreeSet<_> = self
            .live
            .lock()
            .unwrap()
            .iter()
            .rev()
            .filter_map(|(&id, row)| (row.is_some() && include(id)).then_some(id))
            .take(count)
            .collect();
        for &generation in victims.iter().rev() {
            Self::release(&self.live, generation, |row| {
                lost.push(CancelledRow {
                    generation,
                    view: row.issuer.id,
                    key: row.key,
                    loss: cause(),
                })
            });
        }
        self.ready
            .retain(|lease| !victims.contains(&lease.0.generation));
    }
}
