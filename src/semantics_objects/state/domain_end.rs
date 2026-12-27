//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/state.rs

use super::*;

impl ModelState {
    /// Whether `domain` ended through a qualified successful
    /// `C_Finalize` with nothing of it left unfinished (completed
    /// history). False for a live, unknown or otherwise ended domain.
    pub(in crate::semantics_objects) fn domain_completed(&self, domain: ObjectDomain) -> bool {
        self.domains
            .get(&domain)
            .is_some_and(|state| state.ended == Some(ObjectGap::Finalize) && state.completed)
    }

    // -----------------------------------------------------------------------
    // boundaries
    // -----------------------------------------------------------------------

    /// End every live session/view of a domain. An ended domain admits
    /// nothing further, so its tickets are released: any late completion is
    /// a stale token and cannot join.
    pub(super) fn end_domain(
        &mut self,
        domain: ObjectDomain,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        self.clear_domain(domain, reason, effects);
        for token in self.domain_calls(domain) {
            self.remove_call(token, ledger);
        }
        let state = self.domains.get_mut(&domain).expect("domain");
        state.ended = Some(reason);
        state.bootstrap = None;
        state.initialized = false;
        // Ended sessions dispose their deferred records above; flush
        // the queued releases so no dead charge denies later admissions.
        self.flush_deferred_releases(ledger);
    }

    pub(super) fn clear_domain(
        &mut self,
        domain: ObjectDomain,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
    ) {
        for id in self.live_views(domain) {
            self.end_view(id, Lifetime::Retired(reason), effects);
        }
        let live: Vec<SessionIncarnation> = self.domains[&domain]
            .live_sessions
            .values()
            .copied()
            .collect();
        for s in live {
            self.end_session(s, SessionEnd::Uncertain(reason), effects);
        }
        let leftovers: Vec<(SessionIncarnation, ObjectHandle)> =
            self.domains[&domain].bindings.keys().copied().collect();
        for (s, h) in leftovers {
            self.set_binding(domain, s, h, None);
        }
        for token in self.domain_calls(domain) {
            self.fence(token);
        }
    }

    pub(super) fn fence(&mut self, token: CallToken) {
        let Some(call) = self.pending.get_mut(&token) else {
            return;
        };
        if call.fenced || call.end_applied {
            return;
        }
        call.fenced = true;
        let domain = call.domain;
        let floor = max_opt(Some(call.begin), call.end_cut());
        if let Some(state) = self.domains.get_mut(&domain) {
            state.fence_floor = max_opt(state.fence_floor, floor);
        }
    }

    /// Proof in a domain ends: live continuity is unknown from here on.
    pub(super) fn void_bootstrap(
        &mut self,
        domain: ObjectDomain,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        if !self.domains.contains_key(&domain) {
            return;
        }
        for id in self.live_views(domain) {
            self.end_view(id, Lifetime::Retired(reason), effects);
        }
        let live: Vec<SessionIncarnation> = self.domains[&domain]
            .live_sessions
            .values()
            .copied()
            .collect();
        for s in live {
            self.end_session(s, SessionEnd::Uncertain(reason), effects);
        }
        let leftovers: Vec<(SessionIncarnation, ObjectHandle)> =
            self.domains[&domain].bindings.keys().copied().collect();
        for (s, h) in leftovers {
            self.set_binding(domain, s, h, None);
        }
        let max_cut = self.domains[&domain].cuts.iter().next_back().copied();
        let state = self.domains.get_mut(&domain).expect("domain");
        state.bootstrap = None;
        state.initialized = false;
        state.fence_floor = max_opt(
            max_opt(state.fence_floor, state.covered),
            max_opt(state.applied, max_cut),
        );
        // Never wrap: a reused generation could revive a stale snapshot.
        let Some(next) = state.generation.checked_add(1) else {
            self.gap(ObjectGap::IdExhausted);
            self.end_domain(domain, ObjectGap::IdExhausted, effects, ledger);
            return;
        };
        state.generation = next;
        // Retired sessions dispose their deferred records above; flush
        // the queued releases so no dead charge denies later admissions.
        // (The exhaustion arm returns through `end_domain`, which flushes.)
        self.flush_deferred_releases(ledger);
    }

    /// A contradicted or unrepresentable history (`reason`): downgrade every
    /// published join in the domain,
    /// retire live continuity, fence pending tickets and require a new
    /// bootstrap above everything seen.
    pub(super) fn contradict(
        &mut self,
        domain: ObjectDomain,
        reason: ObjectGap,
        cut: Option<u64>,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        self.gap(reason);
        let ids: Vec<ObjectId> = self
            .objects
            .iter()
            .filter(|(_, v)| v.domain == domain && v.attribution == Attribution::Valid)
            .map(|(id, _)| *id)
            .collect();
        // Seal bound (journal `SealEffectBound`): only a `Valid` view
        // downgrades, and only allocation makes a view `Valid`.
        for id in ids {
            if let Some(view) = self.objects.get_mut(&id) {
                view.attribution = Attribution::Downgraded(reason);
            }
            effects.push(ObjectEffect::Downgraded { object: id, reason });
        }
        for token in self.domain_calls(domain) {
            self.fence(token);
        }
        self.void_bootstrap(domain, reason, effects, ledger);
        let state = self.domains.get_mut(&domain).expect("domain");
        state.fence_floor = max_opt(state.fence_floor, cut);
    }

    #[cfg(test)]
    pub(in crate::semantics_objects) fn invalidate(
        &mut self,
        scope: AffectedScope,
        reason: ObjectGap,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        self.gap(reason);
        match scope {
            AffectedScope::Capture => {
                let domains: Vec<ObjectDomain> = self.domains.keys().copied().collect();
                for domain in domains {
                    self.invalidate_domain(domain, reason, &mut effects, ledger);
                }
            }
            AffectedScope::Domain(domain) => match self.held(domain) {
                Ok(()) => self.invalidate_domain(domain, reason, &mut effects, ledger),
                Err(unheld) => self.gap_effect(&mut effects, unheld),
            },
            AffectedScope::Session(domain, handle) => {
                if let Err(unheld) = self.held(domain) {
                    self.gap_effect(&mut effects, unheld);
                    return effects;
                }
                // One rule, with or without pending tickets: a session loss is
                // an uncertain close plus an uncertain destroy over its
                // compatible scope.
                let live = self.domains[&domain].live_sessions.get(&handle).copied();
                let scope = self.session_scope(live);
                if let Some(s) = live {
                    self.end_session_uncertain(s, reason, &mut effects);
                }
                self.close_other_views(domain, live, scope, false, reason, &mut effects);
                let affected: Vec<CallToken> = self
                    .domain_calls(domain)
                    .into_iter()
                    .filter(|t| {
                        let c = &self.pending[t];
                        !c.end_applied
                            && (c.session_handle() == Some(handle)
                                || c.completion
                                    .as_ref()
                                    .is_some_and(|d| d.session_out == HandleInput::Value(handle)))
                    })
                    .collect();
                self.fence_and_void(domain, affected, reason, &mut effects, ledger);
            }
            AffectedScope::Slot(domain, slot_scope) => {
                if let Err(unheld) = self.held(domain) {
                    self.gap_effect(&mut effects, unheld);
                    return effects;
                }
                let handles = self.end_scope_sessions(domain, slot_scope, reason, &mut effects);
                let affected: Vec<CallToken> = self
                    .domain_calls(domain)
                    .into_iter()
                    .filter(|t| {
                        let c = &self.pending[t];
                        !c.end_applied
                            && (c.session_handle().is_none_or(|h| handles.contains(&h))
                                || c.scope.compatible(slot_scope))
                    })
                    .collect();
                self.fence_and_void(domain, affected, reason, &mut effects, ledger);
            }
        }
        effects
    }

    #[cfg(test)]
    pub(super) fn fence_and_void(
        &mut self,
        domain: ObjectDomain,
        affected: Vec<CallToken>,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        if affected.is_empty() {
            // No void follows on this path, but the caller may have
            // disposed sessions already: flush their queued releases.
            self.flush_deferred_releases(ledger);
            return;
        }
        for token in affected {
            self.fence(token);
        }
        // A lost ticket may have affected any compatible scope at an unknown
        // time: proof in the whole domain ends until a new bootstrap.
        self.void_bootstrap(domain, reason, effects, ledger);
    }

    #[cfg(test)]
    pub(super) fn invalidate_domain(
        &mut self,
        domain: ObjectDomain,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        match reason {
            ObjectGap::Exec | ObjectGap::Fork | ObjectGap::Unload | ObjectGap::Finalize => {
                self.end_domain(domain, reason, effects, ledger);
            }
            _ => {
                self.clear_domain(domain, reason, effects);
                self.void_bootstrap(domain, reason, effects, ledger);
            }
        }
    }

    /// Unbounded-abandonment disposal for one domain: the specified
    /// abandonment-disposal path (S2). Conservative fencing is retained
    /// (every pending ticket fenced, views/sessions retired, bootstrap
    /// voided) and call storage is then released — unlike plain
    /// invalidation, which keeps fenced tickets against late terminals
    /// the abandoned frame will never deliver. Emits no disposal-bound
    /// effect: the incarnation stays refused, never rebootstrap'd above
    /// an invented cut. The journal's permanent-refusal paths call this
    /// wherever adapter custody is deleted with the refusal.
    pub(in crate::semantics_objects) fn abandon_domain(
        &mut self,
        domain: ObjectDomain,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        let mut retirement = DomainRetirement::abandon(domain);
        let mut units = usize::MAX;
        let done = self.retire_domain_step(&mut retirement, ledger, &mut effects, &mut units);
        debug_assert!(done, "an unbounded retirement completes");
        effects
    }

    /// Advance one resumable domain retirement ([`DomainRetirement`]) by
    /// at most `*units` leaf units, debiting each unit before its row is
    /// read: the start (held check plus the published refusal), one per
    /// examined binding, live session or call ticket, and the closing
    /// bookkeeping. Returns true when the retirement completed. The
    /// refusal publishes on the first unit (bootstrap and initialization
    /// cleared), so no call in the domain qualifies while later rows
    /// retire across credits; the row order and the effects are exactly
    /// the atomic order: views, sessions, leftover bindings, then (for an
    /// abandonment) call fences and call storage, then the closing
    /// fence/generation bookkeeping. The atomic [`Self::abandon_domain`]
    /// and the voided [`Self::outcome_lost`] arm run this same cursor
    /// with an unlimited budget, so there is one implementation.
    pub(in crate::semantics_objects) fn retire_domain_step(
        &mut self,
        retirement: &mut DomainRetirement,
        ledger: &mut super::super::journal::StagingLedger,
        effects: &mut ObjectEffects,
        units: &mut usize,
    ) -> bool {
        let cap = *units;
        #[allow(clippy::disallowed_methods)]
        let mut credit = super::super::credit::Credit::slice(cap, units);
        super::super::recovery_cursor::retire_step(
            &mut ModelLeaves::new(self),
            ledger,
            retirement,
            effects,
            &mut credit,
        )
    }

    /// The paid model-row surface for the recovery cursor.
    pub(in crate::semantics_objects) fn leaves(&mut self) -> ModelLeaves<'_> {
        ModelLeaves::new(self)
    }

    /// Per-call disposal for one abandoned effect-free call
    /// (neutral S1 or pure-read object): its outcome is recorded
    /// lost under the named gap and its pending ticket released,
    /// without voiding its domain's bootstrap or retiring any other
    /// view. Effect-free calls apply no object effect and carry no
    /// interference, so their abandonment ends at the call while
    /// the incarnation keeps sealing. Only the journal's per-call
    /// disposal path calls this, with a converted ticket (`Some`)
    /// or `None` when the abandoned call never converted (a bare
    /// loss gap, no ticket to release). A missing ticket counts
    /// stale and disposes; a non-effect-free ticket is refused
    /// (`None`, fail closed) so the caller keeps whole-key refusal
    /// for it. The gate reads the journal's single disposal
    /// predicate over the same function ordinal the journal
    /// partitioned on, so disagreement stays unreachable.
    pub(in crate::semantics_objects) fn dispose_abandoned_per_call(
        &mut self,
        token: Option<CallToken>,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> Option<ObjectEffects> {
        let mut effects = ObjectEffects::default();
        let Some(token) = token else {
            self.gap_effect(&mut effects, ObjectGap::OutcomeLost);
            return Some(effects);
        };
        let Some(call) = self.pending.get(&token) else {
            self.gap_effect(&mut effects, ObjectGap::StaleToken);
            return Some(effects);
        };
        if !super::super::journal::abandonment_disposes_per_call(call.function) {
            return None;
        }
        self.gap_effect(&mut effects, ObjectGap::OutcomeLost);
        self.remove_call(token, ledger);
        Some(effects)
    }

    // -----------------------------------------------------------------------
    // projection and cost
    // -----------------------------------------------------------------------

    /// A terminal outcome the producer lost, bounded by an upper cut. A
    /// lost ticket is released (freeing its pending slot) and its possible
    /// scope invalidated; an unfenced one also ends proof, since its effect
    /// time is unknown. A bound on refused begins lifts their in-flight
    /// fence. Either way a new bootstrap must lie above the bound.
    #[cfg(test)]
    pub(in crate::semantics_objects) fn exhaust_generation(&mut self, domain: ObjectDomain) {
        if let Some(state) = self.domains.get_mut(&domain) {
            state.generation = u64::MAX;
        }
    }

    pub(in crate::semantics_objects) fn outcome_lost(
        &mut self,
        lost: LostOutcome,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        let (domain, upper) = match lost {
            LostOutcome::Ticket(token, upper) => {
                let Some(call) = self.pending.get(&token) else {
                    self.gap_effect(&mut effects, ObjectGap::StaleToken);
                    return effects;
                };
                // The bound must cover the ticket's own cuts.
                let own = max_opt(Some(call.begin), call.end_cut()).unwrap_or(call.begin);
                if upper.0 < own {
                    self.gap_effect(&mut effects, ObjectGap::MalformedFact);
                    return effects;
                }
                let (domain, fenced) = (call.domain, call.fenced);
                let scope = self.call_scope(call);
                if !fenced {
                    self.void_bootstrap(domain, ObjectGap::OutcomeLost, &mut effects, ledger);
                }
                self.remove_call(token, ledger);
                self.retire_scope(domain, scope, ObjectGap::OutcomeLost, &mut effects);
                (domain, upper.0)
            }
            LostOutcome::Refused(domain, upper) => {
                if let Err(unheld) = self.held(domain) {
                    self.gap_effect(&mut effects, unheld);
                    return effects;
                }
                let state = self.domains.get_mut(&domain).expect("held domain");
                if state.refused_in_flight.is_some_and(|cut| upper.0 >= cut) {
                    state.refused_in_flight = None;
                }
                (domain, upper.0)
            }
            LostOutcome::Voided(domain, upper) => {
                // The void proves the interval lost, not over: in-flight
                // refusals stay until a covering bound arrives. One
                // implementation with the resumable retirement cursor.
                let mut retirement = DomainRetirement::void(domain, upper);
                let mut units = usize::MAX;
                let done =
                    self.retire_domain_step(&mut retirement, ledger, &mut effects, &mut units);
                debug_assert!(done, "an unbounded retirement completes");
                return effects;
            }
        };
        self.gap(ObjectGap::OutcomeLost);
        if let Some(state) = self.domains.get_mut(&domain) {
            state.fence_floor = max_opt(state.fence_floor, Some(upper));
        }
        effects
    }
}
