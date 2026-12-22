//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/snapshot.rs

use super::*;

/// DISCOVERY items moved out of the kernel ring but not yet applied (RB-2).
/// Discovery is *applied* on frames and pause cycles, but the ring is
/// emptied into this FIFO on every capture tick and between startup phases,
/// so a slow frame or a long startup no longer overflows it. Every consumer
/// dequeues through the session, which serves this FIFO first: ring order
/// is preserved and no item is ever dropped here. Staging stops at the
/// shared allowance; beyond it records wait in the kernel ring, where
/// overflow is counted by the producer as ring loss.
#[derive(Default)]
pub(crate) struct DiscoveryStage {
    pub(in crate::attach) items: std::collections::VecDeque<events::DiscoveryItem>,
}

/// What one staging call moved: how many items entered the FIFO, and
/// whether staging stopped at the shared allowance with the quantum
/// unspent (the ring still holds whatever it holds; only the next drain
/// settles the FIFO and frees the allowance).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiscoveryStageOutcome {
    pub(crate) staged: usize,
    pub(crate) capacity_blocked: bool,
}

impl DiscoveryStage {
    /// About 3.7 MiB of 920-byte records, more than one full shared-scope
    /// ring.
    pub(crate) const CAPACITY: usize = 4096;

    /// Moves up to `quantum` items from `next` into the FIFO without
    /// letting the FIFO exceed `shared_cap` — the shared 4,096-item
    /// allowance minus whatever the Engine already holds, computed by the
    /// caller. The cap is enforced here, structurally: no caller quantum
    /// can stage past it, and the outcome reports whether the allowance
    /// (rather than the quantum or an empty ring) stopped the move.
    pub(crate) fn stage(
        &mut self,
        quantum: usize,
        shared_cap: usize,
        mut next: impl FnMut() -> Option<events::DiscoveryItem>,
    ) -> DiscoveryStageOutcome {
        let mut staged = 0;
        while staged < quantum && self.items.len() < shared_cap.min(Self::CAPACITY) {
            let Some(item) = next() else {
                return DiscoveryStageOutcome {
                    staged,
                    capacity_blocked: false,
                };
            };
            self.items.push_back(item);
            staged += 1;
        }
        let capacity_blocked =
            staged < quantum && self.items.len() >= shared_cap.min(Self::CAPACITY);
        DiscoveryStageOutcome {
            staged,
            capacity_blocked,
        }
    }

    /// Whether the idle wait polls DISCOVERY beside EVENTS: only while
    /// the staged FIFO plus what the Engine still holds leaves room under
    /// the shared allowance. A snapshot per call: staging past the call
    /// flips the next decision, never the returned set.
    pub(crate) fn poll_discovery(staged_len: usize, engine_held: usize) -> bool {
        staged_len.saturating_add(engine_held) < Self::CAPACITY
    }

    pub(crate) fn pop(&mut self) -> Option<events::DiscoveryItem> {
        self.items.pop_front()
    }

    pub(crate) fn take(&mut self) -> Vec<events::DiscoveryItem> {
        self.items.drain(..).collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }
}

/// Both lazy Session routes create and wire the one retained consumer here.
pub(crate) fn ensure_pid_discovery_consumer_with<S: events::RecordSource>(
    consumer: &mut Option<events::DiscoveryDrain<S>>,
    tap: Option<&PidLifecycleTap>,
    create: impl FnOnce() -> Result<events::DiscoveryDrain<S>>,
) -> Result<bool> {
    let created = consumer.is_none();
    if created {
        let mut drain = create().inspect_err(|_| {
            if let Some(tap) = tap {
                tap.observe_failure();
            }
        })?;
        if let Some(tap) = tap {
            drain
                .attach_pid_lifecycle_tap(tap.clone())
                .map_err(|reason| anyhow!("PID lifecycle consumer: {reason:?}"))?;
        }
        *consumer = Some(drain);
    } else if let Some(tap) = tap {
        consumer
            .as_mut()
            .expect("checked consumer")
            .attach_pid_lifecycle_tap(tap.clone())
            .map_err(|reason| anyhow!("PID lifecycle consumer: {reason:?}"))?;
    }
    Ok(created)
}

pub(in crate::attach) fn invalidate_pid_session(
    pairs: &mut pid_continuity::PairBook,
    tap: Option<&PidLifecycleTap>,
) {
    pairs.invalidate_all();
    if let Some(tap) = tap {
        tap.invalidate_terminal();
    }
}

/// The terminal collection's staged branch must refuse continuity before its
/// early return, just as the raw bounded poll does before touching the ring.
pub(crate) fn collect_staged_discovery_to_position<S: events::BoundedRecordSource>(
    staged: &mut DiscoveryStage,
    consumer: &mut events::DiscoveryDrain<S>,
    stop: usize,
    quantum: usize,
) -> Result<(Vec<p11scope_ebpf_common::DiscoveryRecord>, u64, bool, bool)> {
    consumer.invalidate_pid_lifecycle_terminal();
    let mut records = Vec::new();
    let mut malformed = 0u64;
    let mut left = quantum;
    while left > 0 {
        let Some(item) = staged.pop() else {
            break;
        };
        match item {
            events::DiscoveryItem::Record(record) => records.push(record),
            events::DiscoveryItem::Malformed => malformed = malformed.saturating_add(1),
        }
        left -= 1;
    }
    if left == 0 {
        return Ok((records, malformed, false, true));
    }
    let (post_q_record, backlog) =
        events::poll_discovery_to_position(consumer, stop, Some(left), |item| {
            match item {
                events::DiscoveryItem::Record(record) => records.push(record),
                events::DiscoveryItem::Malformed => malformed = malformed.saturating_add(1),
            }
            std::ops::ControlFlow::Continue(())
        })?;
    Ok((records, malformed, post_q_record, backlog))
}

/// How far the session has read the DISCOVERY ring, read together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiscoveryRingState {
    /// Items taken off the ring, malformed ones included.
    pub(crate) consumed: u64,
    /// `consumed` at the last read that found the ring truly empty.
    pub(crate) drained_at: Option<u64>,
    /// Taken items still waiting in the session's FIFO.
    pub(crate) staged: usize,
}
