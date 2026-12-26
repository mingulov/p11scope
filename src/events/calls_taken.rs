//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! How many calls left an event ring, counted by the reader itself.

use super::*;

/// The calls taken from one ring, whoever took them and whatever became of
/// them. Shared: the number stays readable when the reader is gone.
#[derive(Clone, Debug, Default)]
pub(crate) struct CallsTaken(Arc<AtomicU64>);

impl CallsTaken {
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn add(&self, calls: u64) {
        self.0.fetch_add(calls, Ordering::Relaxed);
    }

    /// Whether both count the same ring.
    pub(crate) fn same_ring(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// THE step for every record that leaves the ring as a whole call. A call
/// that stands there as its beginning and its end comes here with the end.
pub(super) fn note_taken(
    taken: &CallsTaken,
    tap: Option<&crate::attach::detailed_identity::ProofTap>,
    event: &Event,
) {
    if event.event_type == p11scope_ebpf_common::event_type::CALL {
        taken.add(1);
    }
    if let Some(tap) = tap {
        tap.observe_call(event);
    }
}
