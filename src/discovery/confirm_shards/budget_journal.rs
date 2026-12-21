//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/confirm_shards.rs
//!
//! The maps read budget journal and leased reader.

use super::*;

pub(super) struct BudgetJournal {
    pub(super) shadow: CaptureWorkBudget,
    pub(super) start: JournalState,
    pub(super) actions: Vec<BudgetAction>,
}

impl BudgetJournal {
    pub(super) fn new(budget: &CaptureWorkBudget) -> Self {
        Self {
            shadow: budget.shard_shadow(),
            start: JournalState::of(budget),
            actions: Vec::new(),
        }
    }

    pub(super) fn spend(&mut self) -> Result<(), &'static str> {
        let out = self.shadow.spend(1);
        self.actions.push(BudgetAction::Spend(out));
        out
    }

    /// The caller exclusively owns the capture budget between preview and
    /// commit. Any disagreement refuses publication in release builds too.
    pub(super) fn commit(self, budget: &mut CaptureWorkBudget) -> Result<(), &'static str> {
        if self.start != JournalState::of(budget) {
            return Err(DIVERGED);
        }
        for action in self.actions {
            let agrees = match action {
                BudgetAction::Deadline(now, expected) => budget.check_deadline(now) == expected,
                BudgetAction::Allowed(wanted, expected) => {
                    MapsReadBudget::allowed_capture_io(budget, wanted) == expected
                }
                BudgetAction::Io(bytes) => {
                    budget.record_io(bytes);
                    true
                }
                BudgetAction::Stop(expected) => budget.take_scan_stop_reason() == expected,
                BudgetAction::Spend(expected) => budget.spend(1) == expected,
            };
            if !agrees {
                return Err(DIVERGED);
            }
        }
        if JournalState::of(budget) != JournalState::of(&self.shadow) {
            return Err(DIVERGED);
        }
        Ok(())
    }
}

impl MapsReadBudget for BudgetJournal {
    fn has_deadline(&self) -> bool {
        self.shadow.has_deadline()
    }
    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str> {
        let out = self.shadow.check_deadline(now);
        self.actions.push(BudgetAction::Deadline(now, out));
        out
    }
    fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        let out = MapsReadBudget::allowed_capture_io(&mut self.shadow, wanted);
        self.actions.push(BudgetAction::Allowed(wanted, out));
        out
    }
    fn record_io(&mut self, bytes: usize) {
        self.shadow.record_io(bytes);
        self.actions.push(BudgetAction::Io(bytes));
    }
    fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        let out = self.shadow.take_scan_stop_reason();
        self.actions.push(BudgetAction::Stop(out));
        out
    }
}

/// Declaration order closes a real maps reader before returning its slots.
pub(super) struct LeasedReader<R> {
    pub(super) inner: R,
    pub(super) _lease: FdLease,
}

impl<R: Read> Read for LeasedReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(bytes)
    }
}
