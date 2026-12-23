//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/leader_exit.rs
//! Every leader exit once, and when an entry may be forgotten.
//!
//! The ledger answers one question: did the process that made a record exit
//! after it, so that a live process with the same pid is a successor? Its
//! only reader asks with the pid of a record it holds. An entry whose pid no
//! waiting record names can still be asked for by a record the ring has not
//! given up yet, so entries retire only when the ring provably holds
//! nothing: it was read empty, nothing was read since, nothing is staged and
//! the engine received every item taken off it ([`DiscoveryRingProof`]).
//! Without that proof the ledger keeps everything, and past its bound it
//! drops further exits. That loses nothing by itself: a gap exists only when a
//! record asks about a time that a dropped exit could have answered for.

use super::*;
use crate::attach::DiscoveryRingState;

/// The ledger starts retiring only at a quarter of its bound, so one sweep
/// serves at least that many exits.
pub(crate) const EXIT_ORDER_RETIRE_FLOOR: usize = MAX_SCAN_PIDS / 4;

pub(crate) const EXIT_ORDER_LEDGER_OVERFLOW_REASON: &str = "the bounded exit-order ledger overflowed; pid-reuse order proofs past the bound are unavailable";

/// No record is under way between the ring and the engine. Only
/// [`ExitOrderLedger::ring_proof`] makes one, and only forgetting recorded
/// exits takes one.
struct DiscoveryRingProof(());

/// What the last proof attempt found; a refusal names the clause that
/// failed. A staged item also makes the received count fall short, so
/// `Staged` is decided first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExitOrderRingProof {
    Proven,
    /// The session never read the ring.
    NoConsumer,
    /// No read has found the ring empty.
    NeverDrained,
    /// Items were taken after the last empty read.
    ConsumedSinceDrain,
    Staged,
    /// Items left the ring that the engine never received.
    Undelivered {
        consumed: u64,
        received: u64,
    },
    /// The engine counted more items than left the ring.
    OverDelivered {
        consumed: u64,
        received: u64,
    },
}

owned_state! {
    pub(in crate::discovery::engine) struct ExitOrderLedger {
        /// `(pid, exit hook time)`. Attributing an exit to a generation does
        /// not remove it: a later reuse check still needs the order.
        exits: BTreeSet<(u32, u64)>,
        /// Latest hook time of an exit that no longer fitted, or 0. A
        /// question about a later time is answered as if nothing was dropped.
        dropped_until: u64,
        /// A question that a dropped exit could have answered was asked.
        undecided: std::cell::Cell<bool>,
        /// Such a question is disclosed.
        disclosed: bool,
        /// Items the engine took from the discovery ring, malformed ones and
        /// ones it dropped included.
        received: u64,
        #[cfg(test)]
        ring_proofs: Vec<ExitOrderRingProof>,
        /// Exits offered to [`Self::record`] that it did not already hold.
        #[cfg(test)]
        recorded: u64,
    }
}

impl ExitOrderLedger {
    pub(super) fn empty() -> Self {
        Self {
            exits: BTreeSet::new(),
            dropped_until: 0,
            undecided: std::cell::Cell::new(false),
            disclosed: false,
            received: 0,
            #[cfg(test)]
            ring_proofs: Vec::new(),
            #[cfg(test)]
            recorded: 0,
        }
    }

    /// Records one exit; a repeated one is the same entry. Past the bound it
    /// is dropped.
    pub(super) fn record(&mut self, pid: u32, hook_ts_ns: u64) {
        #[cfg(test)]
        {
            self.recorded += u64::from(!self.exits.contains(&(pid, hook_ts_ns)));
        }
        if self.exits.len() < MAX_SCAN_PIDS {
            self.exits.insert((pid, hook_ts_ns));
        } else if !self.exits.contains(&(pid, hook_ts_ns)) {
            self.dropped_until = self.dropped_until.max(hook_ts_ns);
        }
    }

    /// An exit of `pid` at or after `at` is on record. When none is, but a
    /// dropped one could have been it, the question stays undecided.
    pub(super) fn has_exit_at_or_after(&self, pid: u32, at: u64) -> bool {
        let found = self
            .exits
            .range((pid, at)..=(pid, u64::MAX))
            .next()
            .is_some();
        if !found && self.dropped_until != 0 && at <= self.dropped_until {
            self.undecided.set(true);
        }
        found
    }

    fn ring_proof(
        &mut self,
        ring: Option<DiscoveryRingState>,
    ) -> Result<DiscoveryRingProof, ExitOrderRingProof> {
        use ExitOrderRingProof as Found;
        let received = self.received;
        let found = match ring {
            None => Found::NoConsumer,
            Some(DiscoveryRingState {
                consumed,
                drained_at,
                staged,
            }) => match drained_at {
                None => Found::NeverDrained,
                Some(at) if at != consumed => Found::ConsumedSinceDrain,
                Some(_) if staged != 0 => Found::Staged,
                Some(_) if consumed > received => Found::Undelivered { consumed, received },
                Some(_) if consumed < received => Found::OverDelivered { consumed, received },
                Some(_) => Found::Proven,
            },
        };
        #[cfg(test)]
        {
            self.ring_proofs.push(found);
        }
        match found {
            Found::Proven => Ok(DiscoveryRingProof(())),
            refused => Err(refused),
        }
    }

    /// Forgets every exit whose pid no waiting record names.
    fn retire(&mut self, _proof: &DiscoveryRingProof, waiting: &BTreeSet<u32>) {
        self.exits.retain(|(pid, _)| waiting.contains(pid));
    }
}

impl Engine {
    /// Files the gap of a reuse question that a dropped exit left undecided,
    /// once per capture. It belongs to the subsystem that asked.
    pub(in crate::discovery::engine) fn file_undecided_reuse(&mut self) {
        let ledger = &mut self.leader_exit.order;
        if ledger.undecided.get() && !std::mem::replace(&mut ledger.disclosed, true) {
            self.mark_partial("live discovery refresh", EXIT_ORDER_LEDGER_OVERFLOW_REASON);
        }
    }

    /// Items left the discovery ring for the engine, applied or dropped.
    pub(in crate::discovery::engine) fn note_discovery_received(&mut self, items: u64) {
        let ledger = &mut self.leader_exit.order;
        ledger.received = ledger.received.saturating_add(items);
    }

    /// At the start of a frame, with `in_hand` the records it will apply:
    /// forgets the exits no waiting record can ask about, if the ring
    /// provably holds nothing. A view, a queue slot or a live process keeps
    /// no entry: on a busy machine those alone would fill the ledger. Reads
    /// memory only.
    pub(in crate::discovery::engine) fn retire_exit_order_at_ring_proof(
        &mut self,
        session: &dyn EngineSession,
        in_hand: &[QueuedDiscoveryRecord],
    ) {
        if self.leader_exit.order.exits.len() < EXIT_ORDER_RETIRE_FLOOR
            && (self.leader_exit.unmatched_leader_exit_events.len() < EXIT_ORDER_RETIRE_FLOOR
                || self.newcomer.last_walk_start().is_none())
        {
            return;
        }
        let Ok(proof) = self
            .leader_exit
            .order
            .ring_proof(session.discovery_ring_state())
        else {
            return;
        };
        let pid = |record: &DiscoveryRecord| (record.pid_tgid >> 32) as u32;
        let mut waiting: BTreeSet<u32> = in_hand
            .iter()
            .chain(self.intake.pending())
            .map(|queued| pid(&queued.record))
            .collect();
        if let Some(batch) = self.terminal.batch() {
            waiting.extend(batch.records.iter().map(|queued| pid(&queued.record)));
        }
        self.leader_exit.order.retire(&proof, &waiting);
        self.retire_unmatched_exits(waiting);
    }

    /// Makes room for one more counted exit in a full ledger. One batch can
    /// hold more exits than the ledger: they are dispatched after the scope
    /// walk of their own pass, so most of them are settled already. A record
    /// leaves the ring once, so only one that was put back can come again. A
    /// sweep that frees nothing is not repeated before the next walk.
    pub(super) fn has_room_for_unmatched_exit(&mut self) -> bool {
        if self.leader_exit.unmatched_leader_exit_events.len() < MAX_SCAN_PIDS {
            return true;
        }
        let walk = self.newcomer.last_walk_start();
        if walk.is_none() || self.leader_exit.full_at_walk == walk {
            return false;
        }
        let parked = self.intake.pending().iter();
        let batch = self.terminal.batch();
        let held = parked
            .chain(batch.iter().flat_map(|batch| batch.records.iter()))
            .map(|queued| (queued.record.pid_tgid >> 32) as u32)
            .collect();
        self.retire_unmatched_exits(held);
        let room = self.leader_exit.unmatched_leader_exit_events.len() < MAX_SCAN_PIDS;
        if !room {
            self.leader_exit.full_at_walk = walk;
        }
        room
    }

    /// Forgets the counted exits no later step can ask about: no record in
    /// `held` names the pid (a repeated delivery), no view holds it, and the
    /// exit lies before every generation a mark can still name. A process
    /// first listed by the next walk starts at the last walk at the earliest
    /// ([`Self::newcomer_generation_bound`]).
    fn retire_unmatched_exits(&mut self, mut held: BTreeSet<u32>) {
        let Some(last_walk) = self.newcomer.last_walk_start() else {
            return;
        };
        held.extend(self.view_table.views().iter().map(ProcessView::pid));
        let listed = self.newcomer.listed_since();
        let state = &mut self.leader_exit;
        state.unmatched_leader_exit_events.retain(|(pid, at)| {
            held.contains(pid) || *at >= listed.get(pid).copied().unwrap_or(last_walk)
        });
        let kept = &state.unmatched_leader_exit_events;
        state
            .consumed_leader_exit_events
            .retain(|exit| kept.contains(exit));
    }
}
