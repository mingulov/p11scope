//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs
//!
//! The admission owner: the one place that decides which calling process
//! belongs to which provider.
//!
//! Two kinds of evidence come in. A scan pass (or a native commit) shows
//! the mappings of the processes it read; the first call of a process no
//! pass has seen yet names it earlier ([`demand`]), because a short-lived
//! program can start, call and exit inside one pass period. Both go through
//! the same proofs and leave as an [`Admitted`] value. Only this module can
//! build one, and the caller registry takes a caller or makes a
//! "maps this provider" edge only from one. [`ProvenAbsent`] is the
//! counterpart that ends an edge.
//!
//! Evidence that does not decide is never guessed: the calls stay
//! unattributed, named and counted (see [`UnattributedCalls`]).

use super::*;
use crate::attach::capture::DomainCookie;
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::instances::MAX_PENDING;
use crate::inspect_system::ProcessRecord;
use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity;
use p11scope_ebpf_common::ImageIdentity;

#[path = "admission/demand.rs"]
pub(crate) mod demand;
#[path = "admission/demand_attempt.rs"]
mod demand_attempt;
#[path = "admission/demand_notes.rs"]
mod demand_notes;
#[path = "admission/evidence.rs"]
mod evidence;
#[path = "admission/grace.rs"]
mod grace;
#[path = "admission/loss_reach.rs"]
mod loss_reach;
#[path = "admission/terminal.rs"]
mod terminal;

#[cfg(test)]
#[path = "admission/demand_tests.rs"]
mod demand_tests;
#[cfg(test)]
#[path = "admission/owner_tests.rs"]
mod owner_tests;

pub(super) use loss_reach::LossReach;

#[cfg(test)]
pub(crate) use demand_notes::{
    DEMAND_SHED_RESIDUE_SUBJECT, LOST_CALL_SUBJECTS, UNATTRIBUTED_CALLS_SUBJECT,
};
#[cfg(test)]
pub(crate) use terminal::*;

/// A tracked caller proven to be the process some mapping evidence
/// describes: the same process generation and program image. The registry
/// accepts a caller and its provider edges only with this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) struct Admitted {
    caller: CallerId,
    pid: u32,
    /// The `/proc` start time, in clock ticks since boot, where it was read.
    start_time: Option<u64>,
}

impl Admitted {
    pub(crate) fn caller(self) -> CallerId {
        self.caller
    }

    pub(crate) fn pid(self) -> u32 {
        self.pid
    }

    pub(crate) fn start_time(self) -> Option<u64> {
        self.start_time
    }

    /// A scripted caller with a known `/proc` start time.
    #[cfg(test)]
    pub(crate) fn for_test_started(caller: CallerId, pid: u32, start_tick: u64) -> Self {
        Self {
            caller,
            pid,
            start_time: Some(start_tick),
        }
    }

    /// Registry unit tests script callers without a coordinator.
    #[cfg(test)]
    pub(crate) fn for_test(caller: CallerId, pid: u32) -> Self {
        Self {
            caller,
            pid,
            start_time: None,
        }
    }
}

/// A mapping an examined process no longer shows, from evidence that is not
/// older than the caller's first known call into it. The registry ends or doubts
/// an edge for absence only with this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) struct ProvenAbsent {
    caller: CallerId,
    module: ModuleId,
    complete: bool,
}

impl ProvenAbsent {
    pub(crate) fn caller(self) -> CallerId {
        self.caller
    }

    pub(crate) fn module(self) -> ModuleId {
        self.module
    }

    /// Whether the scan was complete, so that absence ends the edge
    /// instead of marking it uncertain.
    pub(crate) fn complete(self) -> bool {
        self.complete
    }

    #[cfg(test)]
    pub(crate) fn for_test(caller: CallerId, module: ModuleId, complete: bool) -> Self {
        Self {
            caller,
            module,
            complete,
        }
    }
}

/// One queued unbound source: trigger facts plus demand bookkeeping.
/// Carried opaquely through the restricted rotation once attempted
/// (see [`demand::AttemptedDemand`]).
#[derive(Debug, Clone)]
pub(crate) struct DemandEntry {
    pid: u32,
    image: ImageIdentity,
    /// The first-seen call slot (reporting only: the entry stands for
    /// every slot of its provider object).
    slot: u32,
    first_call_ns: u64,
    /// Every call this entry carried, across its quanta.
    calls: u64,
    /// The part of `calls` whose quantum's Binding ended with the
    /// image unbound: those calls expired, unattributed.
    shed: u64,
    object: PinnedObjectId,
    /// The module of that object. The probe that recorded the call sits in
    /// this file, so the provider is known even when the process is gone.
    provider: Option<ModuleId>,
    attempts: u8,
    first_seen_binding: u64,
    /// The Binding in which the binder last failed to prepare it (0: never).
    /// It has had its turn there and is tried again in the next one.
    refused_binding: u64,
}

/// Why calls left the queue without a caller and without a row of
/// their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeftUnbound {
    /// Handed to the scan pass to bind.
    HandedToPass,
    /// The binder could not prove its custody.
    Refused,
    /// Dropped at the queue bound.
    QueueFull,
}

/// Calls of this Binding whose source left the queue unbound. The ordinary
/// rotation may still bind the image in the same Binding, so the end of the
/// Binding decides whether they expired.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LeavingCalls {
    image: ImageIdentity,
    calls: u64,
    why: LeftUnbound,
}

/// Exact counts of the calls that reached no caller and have no row of
/// their own yet. A call is counted in one field or in one named row,
/// never in both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[must_use]
pub(crate) struct UnattributedCalls {
    /// The caller was still waiting for admission when the capture ended.
    pub waiting: u64,
    /// The caller was handed to the scan pass, and the calls expired
    /// before a pass bound it.
    pub handed_to_pass: u64,
    /// The binder could not prove the caller's custody.
    pub refused: u64,
    /// The admission queue was full.
    pub queue_full: u64,
}

impl UnattributedCalls {
    pub(crate) fn total(self) -> u64 {
        self.waiting
            .saturating_add(self.handed_to_pass)
            .saturating_add(self.refused)
            .saturating_add(self.queue_full)
    }

    fn add(&mut self, left: LeavingCalls) {
        let count = match left.why {
            LeftUnbound::HandedToPass => &mut self.handed_to_pass,
            LeftUnbound::Refused => &mut self.refused,
            LeftUnbound::QueueFull => &mut self.queue_full,
        };
        *count = count.saturating_add(left.calls);
    }
}

owned_state! {
    /// Everything the admission decision remembers between passes and
    /// between Bindings.
    #[derive(Default)]
    pub(crate) struct Admission {
        /// Callers seen calling and not bound yet, in first-seen order.
        queue: VecDeque<DemandEntry>,
        /// Bindings run so far (the queue's waiting clock). One Binding takes
        /// as many steps as its callers need.
        bindings: u64,
        /// The collection whose callers get their turn now. Its calls were
        /// counted at the first step.
        binding: Option<RawQuantumIdentity>,
        /// This Binding's calls whose source left the queue unbound.
        leaving: Vec<LeavingCalls>,
        unattributed: UnattributedCalls,
        /// Images refused because their calls came before their binding,
        /// with the pass of the first refusal. A binding within the grace
        /// lifts the refusal.
        grace: HashMap<(DomainCookie, u64), u64>,
        /// Terminal contributions of folded callers, evaluated at the fold
        /// under the seated lane subset, so folding never silences the
        /// terminal counts. Callers folded before any lane seated
        /// contribute nothing (disclosed).
        folded_missed: u64,
        folded_refused: u64,
        folded_without_joins: u64,
        /// Each terminal count is computed from stop-time records, so a
        /// repeated terminal call must stay silent.
        reported_never_admitted: bool,
        reported_refused: bool,
        reported_without_joins: bool,
        /// Scripted clock of the demand step, so that scripted horizons can
        /// cover a caller admitted on its first call.
        #[cfg(test)]
        demand_test_clock: Option<fn() -> Option<u64>>,
    }
}

impl Admission {
    /// This Binding's calls of a source that left the queue unbound.
    fn leave(&mut self, image: ImageIdentity, calls: u64, why: LeftUnbound) {
        if calls > 0 {
            self.leaving.push(LeavingCalls { image, calls, why });
        }
    }

    /// Whether a queued caller still waits for its turn in this Binding. The
    /// ones the binder refused in it wait at the end of the queue.
    pub(super) fn caller_waits(&self) -> bool {
        self.queue
            .front()
            .is_some_and(|entry| entry.refused_binding != self.bindings)
    }

    /// The collection of these calls is over: whoever is still queued
    /// is bound too late for them.
    fn expire_waiting_calls(&mut self) {
        for entry in &mut self.queue {
            entry.shed = entry.calls;
        }
    }

    /// The calls counted without a row since the last take. Whoever takes
    /// them names them.
    fn take_unattributed(&mut self) -> UnattributedCalls {
        std::mem::take(&mut self.unattributed)
    }
}
