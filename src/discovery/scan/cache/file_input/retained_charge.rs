//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Parked inputs share the retained file budget. Releasing a row
//! returns its credit even after a collector handoff.

use super::{CaptureWorkBudget, Fault};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub(crate) struct Reservations(Option<Arc<AtomicU64>>);

impl Reservations {
    pub(in crate::discovery::scan) fn bytes(&self) -> u64 {
        self.0
            .as_ref()
            .map_or(0, |total| total.load(Ordering::Acquire))
    }
}

#[derive(Debug)]
pub(super) struct Charge {
    owner: Arc<AtomicU64>,
    bytes: u64,
}

impl Charge {
    pub(super) fn new(budget: &mut CaptureWorkBudget) -> Self {
        Self {
            owner: Arc::clone(
                budget
                    .file_reservations
                    .0
                    .get_or_insert_with(Default::default),
            ),
            bytes: 0,
        }
    }

    pub(super) fn check(&self, budget: &CaptureWorkBudget) -> Result<(), Fault> {
        if budget
            .file_reservations
            .0
            .as_ref()
            .is_some_and(|owner| Arc::ptr_eq(owner, &self.owner))
        {
            Ok(())
        } else {
            Err(Fault::LostInput)
        }
    }

    pub(super) fn park(&mut self, budget: &CaptureWorkBudget, bytes: usize) -> Result<(), Fault> {
        self.check(budget)?;
        let bytes = u64::try_from(bytes).map_err(|_| Fault::Retention)?;
        // Only the active budget can add charges. Drops can run
        // independently and only increase the available headroom.
        let free = budget
            .retained_byte_limit()
            .saturating_sub(budget.retained_cache_bytes);
        if bytes > free {
            return Err(Fault::Retention);
        }
        self.owner.fetch_add(bytes, Ordering::AcqRel);
        self.bytes += bytes;
        Ok(())
    }

    pub(super) fn release(&mut self) {
        if self.bytes != 0 {
            self.owner
                .fetch_sub(std::mem::take(&mut self.bytes), Ordering::AcqRel);
        }
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.release();
    }
}
