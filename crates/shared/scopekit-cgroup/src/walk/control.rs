//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Per-collection cancellation and deadline control.
//!
//! Port of the control section of `src/scope/inventory_cgroup.rs`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectionStop {
    OperatorStop,
    Deadline,
}

/// Cloneable per-collection control, also usable by later scan/commit stages.
/// The first stop reason is sticky and shared by every clone.
#[derive(Clone)]
pub struct CollectionControl {
    deadline: Option<Instant>,
    stop: Arc<AtomicU8>,
    operator_stop_source: Option<Arc<AtomicUsize>>,
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    /// Set once this control's worker job has returned its collection.
    /// The loop's tick latch then leaves a forked worker control alone,
    /// so a stop landing after the return cannot cancel that collection
    /// retroactively. Operator-stop sources still latch this control
    /// itself; the returned collection's frozen work no longer checks it.
    worker_returned: Arc<AtomicBool>,
}

impl CollectionControl {
    pub fn new(deadline: Option<Instant>) -> Self {
        Self::with_clock(deadline, Instant::now)
    }

    pub fn with_clock(
        deadline: Option<Instant>,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        Self {
            deadline,
            stop: Arc::new(AtomicU8::new(0)),
            operator_stop_source: None,
            clock: Arc::new(clock),
            worker_returned: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_operator_stop_source(mut self, source: Arc<AtomicUsize>) -> Self {
        self.operator_stop_source = Some(source);
        self
    }

    /// A worker control for a pass that must complete like a sync
    /// collection (owner rule 2026-11-09): no run deadline, its own
    /// stop latch, the same operator-stop source and clock. The run
    /// control keeps the deadline and still gates later passes; an
    /// operator stop reaches the worker through the shared source,
    /// and the loop latches this same control directly.
    pub fn without_deadline(&self) -> Self {
        Self {
            deadline: None,
            stop: Arc::new(AtomicU8::new(0)),
            operator_stop_source: self.operator_stop_source.clone(),
            clock: Arc::clone(&self.clock),
            worker_returned: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Records that the worker job owning this control has returned.
    pub fn mark_worker_returned(&self) {
        self.worker_returned.store(true, Ordering::Release);
    }

    pub fn worker_returned(&self) -> bool {
        self.worker_returned.load(Ordering::Acquire)
    }

    pub fn cancel(&self) {
        let _ = self
            .stop
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
    }

    pub fn check(&self) -> Result<(), CollectionStop> {
        if self.stop.load(Ordering::Acquire) == 0
            && self
                .operator_stop_source
                .as_ref()
                .is_some_and(|source| source.load(Ordering::Acquire) != 0)
        {
            self.cancel();
        }
        if self.stop.load(Ordering::Acquire) == 0
            && self
                .deadline
                .is_some_and(|deadline| (self.clock)() >= deadline)
        {
            let _ = self
                .stop
                .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire);
        }
        match self.stop.load(Ordering::Acquire) {
            0 => Ok(()),
            1 => Err(CollectionStop::OperatorStop),
            _ => Err(CollectionStop::Deadline),
        }
    }
}
