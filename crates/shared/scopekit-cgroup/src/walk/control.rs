//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Per-collection cancellation and deadline control (stub).

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectionStop {
    OperatorStop,
    Deadline,
}

#[derive(Clone)]
pub struct CollectionControl {
    #[allow(dead_code)]
    stub: (),
}

impl CollectionControl {
    pub fn new(_deadline: Option<Instant>) -> Self {
        todo!("walk port lands with the implementation commit")
    }

    pub fn with_clock(
        _deadline: Option<Instant>,
        _clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        todo!("walk port lands with the implementation commit")
    }

    pub fn with_operator_stop_source(self, _source: Arc<AtomicUsize>) -> Self {
        todo!("walk port lands with the implementation commit")
    }

    pub fn without_deadline(&self) -> Self {
        todo!("walk port lands with the implementation commit")
    }

    pub fn mark_worker_returned(&self) {
        todo!("walk port lands with the implementation commit")
    }

    pub fn worker_returned(&self) -> bool {
        todo!("walk port lands with the implementation commit")
    }

    pub fn cancel(&self) {
        todo!("walk port lands with the implementation commit")
    }

    pub fn check(&self) -> Result<(), CollectionStop> {
        todo!("walk port lands with the implementation commit")
    }
}
