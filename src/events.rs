//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Draining the EVENTS ring buffer into typed `Event` values. Every
//! record is size-checked before it is treated as an `Event`: a record of
//! the wrong length means the writer and reader have drifted, and that
//! must be visible as a `malformed` count, never guessed at via a
//! transmute of the wrong number of bytes.

use crate::attach::detailed_identity::ProofTap;
use crate::bpf_maps::Ebpf;
use anyhow::{Context as _, Result};
use aya::maps::MapData;
use p11scope_ebpf_common::object_journal::{
    JournalRecord, ValidatedJournalEnd, decode_journal_record,
};
use p11scope_ebpf_common::object_wire::{
    OBJECT_TAIL_BYTES, ObjectDescriptorWire, ValidatedObjectCall,
};
use p11scope_ebpf_common::{
    DiscoveryRecord, Event, EventRecord, MAX_DESCRIPTORS, event_type, valid_discovery_record,
};
use std::mem::size_of;
use std::ops::{ControlFlow, Deref};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    os::fd::{AsFd, BorrowedFd},
    sync::Arc,
};

pub(crate) use self::calls_taken::*;
pub(crate) use self::consumption_cut::*;
pub use self::decode::*;
pub(crate) use self::discovery_drain::*;
pub(crate) use self::domains::*;
pub use self::event_drain::*;
pub(crate) use self::polling::*;
pub use self::record_sources::*;
pub(crate) use self::root_tail::*;
#[cfg(test)]
pub(crate) use self::scripted::*;
pub use self::staged::*;

p11scope_ebpf_common::never_implements!(std::fmt::Debug: DecodedEventRecord);
p11scope_ebpf_common::never_implements!(serde::Serialize: DecodedEventRecord);

mod calls_taken;
mod consumption_cut;
mod decode;
mod discovery_drain;
mod domains;
mod event_drain;
mod polling;
mod record_sources;
mod root_tail;
mod scripted;
mod staged;

/// Records one live poll consumes before returning to its caller's duration,
/// signal and `--max-events` checks. Sized against small explicit rings
/// (256 KiB holds 780): a poll stopped here has emptied such a ring
/// repeatedly and leaves only what the producer wrote during the poll
/// itself; an overflow before the next tick is the kernel's loss counter,
/// reported as `LOST n events` / `ring_loss` like any other.
pub const LIVE_POLL_QUANTUM: usize = 4096;

/// Explicit record bound of the post-detach terminal `EVENTS` drain: the
/// terminal poll takes at most this many records, and backlog past it is
/// reported as truncation, never silently absorbed. Sixteen live quanta:
/// about 0.73 of a full ring at the 32 MiB default (89,240 records), kept
/// because the schema pins the bound at 65536. A ring still holding more
/// than that after detach is reported as `terminal_drain_truncated`; the
/// same backlog would have been ring loss under the old 4 MiB ring, so the
/// report is PARTIAL either way, and reaching it needs most of a full
/// ring of detach-window backlog, not ordinary steady state.
pub const TERMINAL_DRAIN_BOUND: usize = 65536;

/// The bound one poll of the `EVENTS` ring gets: the quantum while producers
/// can still refill it, the explicit terminal bound once they are all
/// detached. A partially failed detach keeps the ring live, so it keeps
/// the live bound.
pub fn poll_quantum(producers_detached: bool) -> Option<usize> {
    if producers_detached {
        Some(TERMINAL_DRAIN_BOUND)
    } else {
        Some(LIVE_POLL_QUANTUM)
    }
}

#[cfg(test)]
mod runtime_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) mod root_fence_tests;
