//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::async_ops::AsyncStep;
use super::cursors::{EdgeRetireScope, SessionPost};
use super::earlier_run::LateWork;
use super::observe::{Effect, MechanismClaim};
use super::resources::{ResourceLease, SemanticResourcePool, SemanticResourceRefusal};
use super::work::{AtOnce, CallWork};
use super::{
    AsyncId, CompleteEligible, EdgeMechStat, EdgeSemantics, EffectOrigin, MAX_EDGE_MECHANISMS,
    MAX_EDGE_PROVENANCE_FUNCTIONS, MAX_EDGE_PROVENANCE_RETURNS, NoSink, OpMachine, OpenSession,
    OperationSink, PendingCall, PendingRoute, PreparedResourceTransition, S1Occupancy,
    SemanticCall, resources,
};
use crate::semantics_objects::journal::LeafBudget;
use p11scope_ebpf_common::{SESSION_NONE, SlotSemantics, lifecycle};

impl EdgeSemantics {
    /// A0 lens (R3): this edge's session/operation/mechanism maps.
    /// Read-only; O(structures).
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::EdgeLens {
        use crate::memory_counters::{HEAP_MAP_ENTRY, HEAP_MECH_ROW, counter_row};
        use std::mem::size_of;
        crate::memory_counters::EdgeLens {
            open: counter_row(
                self.open.len(),
                size_of::<(u64, OpenSession)>(),
                HEAP_MAP_ENTRY,
            ),
            active: counter_row(
                self.active.len(),
                size_of::<((u64, u16), OpMachine)>(),
                HEAP_MAP_ENTRY,
            ),
            mechs: counter_row(
                self.mechs.len(),
                size_of::<(u64, EdgeMechStat)>(),
                HEAP_MECH_ROW,
            ),
            pending: counter_row(
                self.pending.len(),
                size_of::<((u64, u32), PendingCall)>(),
                HEAP_MAP_ENTRY,
            ),
            detached: counter_row(
                self.detached.len(),
                size_of::<((u64, u32, crate::semantics_objects::AsyncValue), AsyncId)>(),
                HEAP_MAP_ENTRY,
            ),
        }
    }

    pub(crate) fn with_resources(
        pool: &SemanticResourcePool,
    ) -> Result<Self, SemanticResourceRefusal> {
        let owner = pool.reserve(resources::REDUCER_BASE_CHARGE)?;
        let mut reducer = Self::default();
        reducer.resource_owner = Some(owner);
        Ok(reducer)
    }

    pub(crate) fn observe_with_resources(
        &mut self,
        call: &SemanticCall,
    ) -> Result<u64, SemanticResourceRefusal> {
        let origin = EffectOrigin::placeholder();
        self.observe_with_resources_and_effects(call, &origin, &mut NoSink)
    }

    /// The same resourced observation, plus typed transition
    /// notifications into `sink`: the guarded Joint arm's
    /// S1Only-direct reduction (sibling facts under Joint, or Joint
    /// staging fallback). Unreached while no Joint feed exists.
    pub(crate) fn observe_with_resources_and_effects<S: OperationSink>(
        &mut self,
        call: &SemanticCall,
        origin: &EffectOrigin,
        sink: &mut S,
    ) -> Result<u64, SemanticResourceRefusal> {
        let prepared = match self.prepare_resource_transition(call) {
            Ok(prepared) => prepared,
            Err(refusal) => {
                self.invalidate();
                return Err(refusal);
            }
        };
        assert!(self.resource_transition.is_none());
        self.resource_transition = Some(prepared);
        let refused = self.observe_with_effects(call, origin, sink);
        drop(self.resource_transition.take());
        Ok(refused)
    }

    pub(super) fn prepare_resource_transition(
        &self,
        call: &SemanticCall,
    ) -> Result<PreparedResourceTransition, SemanticResourceRefusal> {
        let owner = self
            .resource_owner
            .as_ref()
            .expect("budgeted ingress requires an admitted reducer");
        Ok(PreparedResourceTransition {
            _scratch: owner.scratch()?,
            reservation: owner.reserve(self.preflight_growth(call))?,
        })
    }

    pub(super) fn take_resource_charge(&mut self, bytes: usize) -> Option<ResourceLease> {
        self.resource_transition
            .as_mut()
            .map(|prepared| prepared.reservation.split(bytes))
    }

    pub(super) fn retain_resource_charge(&mut self, bytes: usize) {
        if let Some(lease) = self.take_resource_charge(bytes) {
            self.resource_owner
                .as_mut()
                .expect("admitted owner")
                .absorb(lease);
        }
    }

    pub(super) fn release_resource_charge(&mut self, bytes: usize) {
        if let Some(owner) = self.resource_owner.as_mut() {
            owner.release(bytes);
        }
    }

    /// First-wins PENDING routing shared by preflight and execution
    /// (§3.5): at most one live fact per (session, target).
    pub(super) fn route_pending(&self, call: &SemanticCall) -> PendingRoute {
        let descriptor =
            crate::kinds::descriptor(&call.function).unwrap_or(SlotSemantics::COUNT_ONLY);
        let Some(function) = crate::kinds::function_id(&call.function) else {
            return PendingRoute::Unroutable;
        };
        if descriptor.lifecycle == lifecycle::OPEN_SESSION && call.session == SESSION_NONE {
            return PendingRoute::Unroutable;
        }
        // No test bump here: the admission cursor charges and counts this
        // lookup at its own read site.
        if self.pending.contains_key(&(call.session, function)) {
            return PendingRoute::Duplicate;
        }
        let charge = Self::async_charge(call, &descriptor);
        PendingRoute::Fresh {
            function,
            descriptor,
            charge,
        }
    }

    /// Exactly-one completion eligibility shared by preflight and
    /// execution (§3.3): the pending (session, target) plus detached
    /// ids owned by the completer for that target.
    pub(super) fn complete_eligible(&self, session: u64, target: u32) -> CompleteEligible {
        let pending_key = (session, target);
        let has_pending = self.pending.contains_key(&pending_key);
        let mut detached_match = None;
        let mut detached_count = 0usize;
        for (key, id) in &self.detached {
            if id.owner == Some(session) && key.1 == target {
                detached_count += 1;
                detached_match = Some(*key);
            }
        }
        let eligible = usize::from(has_pending) + detached_count;
        if eligible != 1 {
            return if eligible >= 2 {
                CompleteEligible::Many
            } else {
                CompleteEligible::Zero
            };
        }
        if has_pending {
            CompleteEligible::Pending(pending_key)
        } else {
            CompleteEligible::Detached(detached_match.expect("sole eligible record"))
        }
    }

    /// The bytes that the call can add to the retained state.
    /// [`Self::work_of`] says what it will do; every further condition is asked
    /// of the code that does it. No accumulated provenance scan, deletion
    /// credit or cloned reducer.
    pub(super) fn preflight_growth(&self, call: &SemanticCall) -> usize {
        let work = self
            .work_of(call, &mut LeafBudget::new(usize::MAX))
            .expect("no limit");
        self.growth_of(work, call)
    }

    fn growth_of(&self, work: CallWork, call: &SemanticCall) -> usize {
        let descriptor =
            crate::kinds::descriptor(&call.function).unwrap_or(SlotSemantics::COUNT_ONLY);
        match work {
            CallWork::Nothing
            | CallWork::EndAll(_)
            | CallWork::AtOnce(AtOnce::OperationGone) => 0,
            CallWork::End(EdgeRetireScope::Session {
                session,
                post: SessionPost::Open { .. },
                ..
            }) => {
                // The session that had the number is forgotten first.
                let others = self.open.len() - usize::from(self.open.contains_key(&session));
                if Self::session_fits(others) {
                    resources::OPEN_BINDING_CHARGE
                } else {
                    0
                }
            }
            CallWork::End(_) => 0,
            CallWork::Queue => match self.route_pending(call) {
                PendingRoute::Fresh { charge, .. } => charge,
                PendingRoute::Unroutable | PendingRoute::Duplicate => 0,
            },
            CallWork::AtOnce(AtOnce::EarlierRun) => {
                if LateWork::of(call, &descriptor).records_mechanism() {
                    self.claim_growth(call, &descriptor)
                } else {
                    0
                }
            }
            CallWork::AtOnce(AtOnce::Async) => self.answered_growth(call),
            CallWork::AtOnce(AtOnce::Completed) => self.completed_growth(call, &descriptor),
        }
    }

    /// An async call adds only what the call that it answers adds.
    fn answered_growth(&self, completion: &SemanticCall) -> usize {
        let AsyncStep::Complete(eligible) = self.async_step(completion) else {
            return 0;
        };
        let (waiting, origin) = match eligible {
            CompleteEligible::Pending(key) => {
                let record = &self.pending[&key];
                (&record.call, &record.origin)
            }
            CompleteEligible::Detached(key) => {
                let record = &self.detached[&key];
                (&record.call, &record.origin)
            }
            CompleteEligible::Zero | CompleteEligible::Many => return 0,
        };
        if !self.origin_matches(completion.session, origin) {
            return 0;
        }
        let answered = Self::answered_call(completion, waiting.clone());
        let descriptor =
            crate::kinds::descriptor(&answered.function).unwrap_or(SlotSemantics::COUNT_ONLY);
        self.growth_of(self.work_of_answered(&answered, &descriptor), &answered)
    }

    fn claim_growth(&self, call: &SemanticCall, descriptor: &SlotSemantics) -> usize {
        match self.mechanism_claim(call, descriptor) {
            MechanismClaim::Record(bytes) => bytes,
            MechanismClaim::Nothing | MechanismClaim::NoRoom => 0,
        }
    }

    /// The bytes of [`Self::apply_completed`].
    fn completed_growth(&self, call: &SemanticCall, descriptor: &SlotSemantics) -> usize {
        let effect = Effect::of(descriptor);
        let mut bytes = if effect.claims_mechanism() {
            self.claim_growth(call, descriptor)
        } else {
            0
        };
        match effect {
            Effect::Init if Self::init_binds(call) && !Self::init_cancels(call, descriptor) => {
                let mut added = 0;
                for (bit, _) in crate::semantics::operation_bits(descriptor.operations) {
                    let key = (call.session, bit);
                    if !self.active.contains_key(&key) && self.machine_fits(key, added) {
                        bytes += resources::ACTIVE_MACHINE_CHARGE;
                        added += 1;
                    }
                }
            }
            Effect::Operations => {
                for mechanism in self.bound_mechanisms(call.session, descriptor) {
                    bytes += self.provenance_growth(mechanism, call, call.rv);
                }
            }
            Effect::Init | Effect::Direct | Effect::Nothing => {}
        }
        bytes
    }

    pub(super) fn async_charge(call: &SemanticCall, descriptor: &SlotSemantics) -> usize {
        let count = descriptor.operations.count_ones() as usize;
        let origin = if count == 0 {
            0
        } else {
            count.next_power_of_two().max(4) * std::mem::size_of::<(u16, Option<u64>)>()
                + resources::OWNED_ALLOCATION_PADDING
        };
        resources::ASYNC_FACT_CHARGE
            + call.function.len()
            + resources::OWNED_ALLOCATION_PADDING
            + origin
    }

    pub(super) fn provenance_growth(&self, mechanism: u64, call: &SemanticCall, rv: u64) -> usize {
        let stat = self.mechs.get(&mechanism);
        if stat.is_none() && self.mechs.len() >= MAX_EDGE_MECHANISMS {
            return 0;
        }
        let mut bytes = if stat.is_none() {
            resources::MECHANISM_CHARGE
        } else {
            0
        };
        if stat.is_none_or(|s| {
            !s.functions.contains(&call.function)
                && s.functions.len() < MAX_EDGE_PROVENANCE_FUNCTIONS
        }) {
            bytes += resources::FUNCTION_CHARGE
                + call.function.len()
                + resources::OWNED_ALLOCATION_PADDING;
        }
        if stat.is_none_or(|s| {
            !s.returns.contains(&rv) && s.returns.len() < MAX_EDGE_PROVENANCE_RETURNS
        }) {
            bytes += resources::RETURN_CHARGE;
        }
        bytes
    }

    pub(crate) fn resource_usage(&self) -> S1Occupancy {
        let mut usage = S1Occupancy {
            open_bindings: self.open.len(),
            active_machines: self.active.len(),
            pending_calls: self.pending.len(),
            detached_calls: self.detached.len(),
            mechanisms: self.mechs.len(),
            ..S1Occupancy::default()
        };
        for stat in self.mechs.values() {
            usage.operation_categories += stat.ops.len();
            usage.provenance_functions += stat.functions.len();
            usage.provenance_returns += stat.returns.len();
            for function in &stat.functions {
                usage.provenance_function_bytes += function.len();
                usage.provenance_function_capacity_bytes += function.capacity();
            }
        }
        for (call, origin) in self
            .pending
            .values()
            .map(|p| (&p.call, &p.origin))
            .chain(self.detached.values().map(|id| (&id.call, &id.origin)))
        {
            usage.async_function_bytes += call.function.len();
            usage.async_function_capacity_bytes += call.function.capacity();
            usage.origin_vectors += 1;
            usage.origin_elements += origin.bits.len();
            usage.origin_capacity_elements += origin.bits.capacity();
        }
        usage
    }
}
