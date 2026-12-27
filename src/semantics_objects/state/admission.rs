//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/state.rs

use super::*;

impl ModelState {
    // -----------------------------------------------------------------------
    // begin / complete
    // -----------------------------------------------------------------------

    #[cfg(test)]
    pub(in crate::semantics_objects) fn begin(
        &mut self,
        origin: OriginFact,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> Result<CallToken, ObjectGap> {
        // Reference/tests entry: production conversion uses
        // `begin_with_effects` so refusal invalidations publish.
        self.begin_with_effects(origin, ledger).0
    }

    /// Admission with its refusal effects: capacity and contradiction
    /// invalidations ride alongside the token, so the production
    /// conversion path publishes them before further publication
    /// instead of dropping them in a local.
    #[cfg(test)]
    pub(in crate::semantics_objects) fn begin_with_effects(
        &mut self,
        origin: OriginFact,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> (Result<CallToken, ObjectGap>, ObjectEffects) {
        self.begin_with_resource(origin, ledger, None)
    }

    pub(in crate::semantics_objects) fn begin_with_resource(
        &mut self,
        origin: OriginFact,
        ledger: &mut super::super::journal::StagingLedger,
        resource: Option<&super::super::journal::ExistingReservation>,
    ) -> (Result<CallToken, ObjectGap>, ObjectEffects) {
        let (domain, cut) = (origin.domain, origin.cut.0);
        let (result, mut effects) = self.admit_with_effects(origin, ledger, resource);
        match result {
            Err(reason @ (ObjectGap::ClosedFrontier | ObjectGap::MalformedFact)) => {
                // Unrepresentable history: a begin the model can no longer
                // order. Proof ends and the fence floor rises above it.
                // It is still a real call that may be running: like a
                // capacity refusal, it blocks bootstrap until bounded.
                self.contradict(domain, reason, Some(cut), &mut effects, ledger);
                if let Some(state) = self.domains.get_mut(&domain) {
                    state.refused_in_flight = max_opt(state.refused_in_flight, Some(cut));
                }
            }
            Err(reason) => self.gap(reason),
            Ok(_) => {}
        }
        (result, effects)
    }

    /// Admission with its capacity-refusal effects: a refused begin is
    /// unrepresented history that may still be running, and its
    /// invalidation effects are observable, never local.
    pub(super) fn admit_with_effects(
        &mut self,
        origin: OriginFact,
        ledger: &mut super::super::journal::StagingLedger,
        resource: Option<&super::super::journal::ExistingReservation>,
    ) -> (Result<CallToken, ObjectGap>, ObjectEffects) {
        let domain = origin.domain;
        let refused = |reason: ObjectGap| (Err(reason), ObjectEffects::default());
        if let Err(reason) = self.held(domain) {
            return refused(reason);
        }
        if self.domains[&domain].ended.is_some() {
            return refused(ObjectGap::DomainEnded);
        }
        let Some(kind) = call_kind(origin.function) else {
            return refused(ObjectGap::UnsupportedFunction);
        };
        let cut = origin.cut.0;
        let state = &self.domains[&domain];
        if let Some(token) = state.keys.get(&origin.key) {
            // An exact re-delivery of an admitted begin is a no-op; the same
            // key at another cut is malformed.
            return refused(if self.pending[token].begin == cut {
                ObjectGap::DuplicateCall
            } else {
                ObjectGap::MalformedFact
            });
        }
        if state.covered.is_some_and(|covered| cut <= covered) {
            return refused(ObjectGap::ClosedFrontier);
        }
        if state.cuts.contains(&cut) {
            return refused(ObjectGap::MalformedFact);
        }
        if self.pending.len() >= self.limits.pending_calls {
            let effects = self.refuse_unrepresented(domain, cut, ledger);
            return (Err(ObjectGap::PendingCapacity), effects);
        }
        let Some(next) = self
            .next_token
            .checked_add(1)
            .filter(|next| *next <= self.limits.max_call_token)
        else {
            let effects = self.refuse_unrepresented(domain, cut, ledger);
            return (Err(ObjectGap::IdExhausted), effects);
        };
        // One shared reservation owner (N1c): the model pending
        // call takes its ticket before the token is consumed, so a
        // refusal burns no token. A full shared census refuses
        // exactly like a full pending table.
        let charged = match resource {
            Some(resource) => {
                ledger.charge_model_from_open(next, size_of::<PendingCall>() as u64, resource)
            }
            None => ledger.charge_model(next, size_of::<PendingCall>() as u64),
        };
        if charged.is_err() {
            let effects = self.refuse_unrepresented(domain, cut, ledger);
            return (Err(ObjectGap::PendingCapacity), effects);
        }
        self.next_token = next;
        let token = CallToken(next);
        let derive_protocol = match origin.entry_mechanism {
            MechanismEvidence::Value(value) => derive_result_protocol(value),
            _ => DeriveResultProtocol::Unavailable,
        };
        let call = PendingCall {
            domain,
            key: origin.key,
            begin: cut,
            entry_ns: origin.entry_ns,
            begin_thread: origin.thread,
            function: origin.function,
            kind,
            session: origin.session,
            inputs: origin.inputs,
            requested: origin.requested,
            derive_protocol,
            entry_mechanism: MechClass::of(origin.entry_mechanism),
            entry_output: origin.entry_output,
            scope: origin.scope,
            completion: None,
            fenced: false,
            begin_applied: false,
            end_applied: false,
            snapshot: EMPTY_SNAPSHOT,
        };
        let state = self.domains.get_mut(&domain).expect("registered domain");
        state.keys.insert(origin.key, token);
        state.cuts.insert(cut);
        self.pending.insert(token, call);
        (Ok(token), ObjectEffects::default())
    }

    /// The journal adapter's consumed-but-unrepresentable begin: recorded
    /// exactly like a model capacity refusal. The domain must be held;
    /// an unheld domain counts its gap instead of recording. Returns the
    /// void's invalidation effects (retired views and sessions) so the
    /// caller publishes them; they are observable, never local.
    pub(in crate::semantics_objects) fn note_refused(
        &mut self,
        domain: ObjectDomain,
        cut: u64,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> ObjectEffects {
        if self.held(domain).is_err() {
            self.gap(ObjectGap::UnknownDomain);
            return ObjectEffects::default();
        }
        let effects = self.refuse_unrepresented(domain, cut, ledger);
        self.gap(ObjectGap::PendingCapacity);
        effects
    }

    /// A refused call is unrepresented history that may still be running:
    /// proof in its domain ends, and no bootstrap is accepted until a
    /// lost-outcome fact bounds it. Existing tickets stay as fences.
    /// Returns the void's invalidation effects for publication.
    pub(super) fn refuse_unrepresented(
        &mut self,
        domain: ObjectDomain,
        cut: u64,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        self.void_bootstrap(domain, ObjectGap::PendingCapacity, &mut effects, ledger);
        if let Some(state) = self.domains.get_mut(&domain) {
            state.fence_floor = max_opt(state.fence_floor, Some(cut));
            state.refused_in_flight = max_opt(state.refused_in_flight, Some(cut));
        }
        effects
    }

    pub(in crate::semantics_objects) fn complete(
        &mut self,
        token: CallToken,
        result: CompletedFact,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        let Some(call) = self.pending.get(&token) else {
            self.gap_effect(&mut effects, ObjectGap::StaleToken);
            return effects;
        };
        let domain = call.domain;
        let cut = result.cut.0;
        if call.fenced {
            self.gap_effect(&mut effects, ObjectGap::FencedCompletion);
            if let Some(state) = self.domains.get_mut(&domain) {
                state.fence_floor = max_opt(state.fence_floor, Some(cut));
            }
            self.remove_call(token, ledger);
            return effects;
        }
        if call.completion.is_some() {
            self.gap_effect(&mut effects, ObjectGap::DuplicateCompletion);
            return effects;
        }
        let state = &self.domains[&domain];
        let contradicts = state.covered.is_some_and(|covered| cut <= covered);
        let malformed_cut = cut <= call.begin || state.cuts.contains(&cut);
        if contradicts || malformed_cut {
            let reason = if contradicts {
                ObjectGap::PrefixContradiction
            } else {
                ObjectGap::MalformedFact
            };
            self.remove_call(token, ledger);
            self.contradict(domain, reason, Some(cut), &mut effects, ledger);
            return effects;
        }
        let malformed = result.end_ns < call.entry_ns;
        let call = self.pending.get_mut(&token).expect("pending call");
        call.completion = Some(Completion {
            cut,
            end_ns: result.end_ns,
            end_thread: result.thread,
            rv: result.rv,
            return_mechanism: result.return_mechanism,
            results: result.results,
            session_out: result.session_out,
            found: result.found,
            attributes: result.attributes,
            malformed,
        });
        self.domains
            .get_mut(&domain)
            .expect("registered domain")
            .cuts
            .insert(cut);
        if malformed {
            self.gap(ObjectGap::MalformedFact);
        }
        effects
    }

    pub(super) fn remove_call(
        &mut self,
        token: CallToken,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        if let Some(call) = self.pending.remove(&token) {
            // The pending ticket returns with its record (N1c). Tokens
            // never recycle, so a removed ticket is never recharged.
            ledger.release_model(token.0);
            if let Some(state) = self.domains.get_mut(&call.domain) {
                state.keys.remove(&call.key);
                state.cuts.remove(&call.begin);
                if let Some(end) = call.end_cut() {
                    state.cuts.remove(&end);
                }
            }
        }
    }

    pub(super) fn domain_calls(&self, domain: ObjectDomain) -> Vec<CallToken> {
        self.domains
            .get(&domain)
            .map(|state| state.keys.values().copied().collect())
            .unwrap_or_default()
    }
}
