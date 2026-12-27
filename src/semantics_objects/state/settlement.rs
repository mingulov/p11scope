//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/state.rs

use super::*;

impl ModelState {
    // -----------------------------------------------------------------------
    // settle
    // -----------------------------------------------------------------------

    #[cfg(test)]
    pub(in crate::semantics_objects) fn settle(
        &mut self,
        prefix: CompleteInputPrefix,
        ledger: &mut super::super::journal::StagingLedger,
    ) -> ObjectEffects {
        self.settle_recorded(prefix, ledger, &mut |_, _| {})
    }

    #[cfg(test)]
    pub(in crate::semantics_objects) fn settle_recorded(
        &mut self,
        prefix: CompleteInputPrefix,
        ledger: &mut super::super::journal::StagingLedger,
        record: &mut impl FnMut(SettlementTransition, std::ops::Range<usize>),
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        self.settle_recorded_into(prefix, ledger, &mut effects, record);
        effects
    }

    /// [`Self::settle_recorded`] appending to `effects` in place, so a
    /// seal keeps one retained effect vector and never holds a second
    /// settlement-sized one. Spans passed to `record` stay relative to
    /// the vector's length at entry.
    pub(in crate::semantics_objects) fn settle_recorded_into(
        &mut self,
        prefix: CompleteInputPrefix,
        ledger: &mut super::super::journal::StagingLedger,
        effects: &mut ObjectEffects,
        record: &mut impl FnMut(SettlementTransition, std::ops::Range<usize>),
    ) {
        let base = effects.effects.len();
        let domain = prefix.domain;
        if let Err(reason) = self.held(domain) {
            self.gap_effect(effects, reason);
            return;
        }
        if self.domains[&domain].ended.is_some() {
            self.gap_effect(effects, ObjectGap::DomainEnded);
            return;
        }
        let frontier = prefix.frontier.0;
        if self.domains[&domain]
            .covered
            .is_some_and(|covered| frontier < covered)
        {
            self.gap_effect(effects, ObjectGap::StalePrefix);
            return;
        }
        if !self.prefix_consistent(domain, frontier, &prefix.open) {
            self.contradict(
                domain,
                ObjectGap::PrefixContradiction,
                None,
                effects,
                ledger,
            );
            // Surface the rejection to the seal: contradict counted it;
            // the effect (pushed, not counted twice) lets the caller
            // refuse a seal whose required alignment was rejected
            // instead of succeeding with the contradiction inside.
            effects.push(ObjectEffect::Gap {
                reason: ObjectGap::PrefixContradiction,
            });
            return;
        }
        if let Some(bootstrap) = prefix.bootstrap {
            self.accept_bootstrap(domain, bootstrap.0, frontier, effects);
        }
        let state = self.domains.get_mut(&domain).expect("registered domain");
        state.covered = max_opt(state.covered, Some(frontier));

        // Watermark: hold back before the earliest unfenced call that is
        // still open at this frontier.
        let tokens = self.domain_calls(domain);
        let earliest_open = tokens
            .iter()
            .map(|t| &self.pending[t])
            .filter(|c| !c.fenced && c.end_cut().is_none_or(|end| end > frontier))
            .map(|c| c.begin)
            .min();
        let watermark = match earliest_open {
            Some(0) => None,
            Some(begin) => Some(frontier.min(begin - 1)),
            None => Some(frontier),
        };
        record(
            SettlementTransition::Prelude,
            0..effects.effects.len() - base,
        );
        let applied = self.domains[&domain].applied;
        if let Some(watermark) = watermark {
            let mut events: Vec<(u64, bool, CallToken)> = Vec::new();
            for token in &tokens {
                let call = &self.pending[token];
                if call.fenced {
                    continue;
                }
                let after = |cut: u64| applied.is_none_or(|a| cut > a) && cut <= watermark;
                if !call.begin_applied && after(call.begin) {
                    events.push((call.begin, false, *token));
                }
                if let Some(end) = call.end_cut()
                    && !call.end_applied
                    && after(end)
                {
                    events.push((end, true, *token));
                }
            }
            events.sort();
            for (_cut, is_end, token) in events {
                // A contradiction inside this replay fences or releases the
                // remaining calls: their events no longer apply.
                let Some(call) = self.pending.get(&token) else {
                    continue;
                };
                let (key, fenced) = (call.key, call.fenced);
                let replay_start = effects.effects.len() - base;
                if fenced {
                    // The end is told all the same, without an effect: the
                    // reader waits for the end of every call.
                    if is_end {
                        let end = SettlementTransition::End {
                            key,
                            token,
                            cut: _cut,
                        };
                        record(end, replay_start..replay_start);
                    }
                    continue;
                }
                #[cfg(test)]
                let effect_start = effects.effects.len() - base;
                if is_end {
                    self.apply_end(token, effects, ledger);
                } else {
                    self.apply_begin(token);
                }
                #[cfg(test)]
                observe_settlement_step(
                    domain,
                    _cut,
                    is_end,
                    token,
                    effect_start..effects.effects.len() - base,
                );
                record(
                    if is_end {
                        SettlementTransition::End {
                            key,
                            token,
                            cut: _cut,
                        }
                    } else {
                        SettlementTransition::Begin {
                            key,
                            token,
                            cut: _cut,
                        }
                    },
                    replay_start..effects.effects.len() - base,
                );
                if self.domains[&domain].ended.is_some() {
                    break;
                }
            }
            let state = self.domains.get_mut(&domain).expect("registered domain");
            state.applied = max_opt(state.applied, Some(watermark));
        }
        let tail_start = effects.effects.len() - base;
        self.prune(domain, ledger);
        record(
            SettlementTransition::Tail,
            tail_start..effects.effects.len() - base,
        );
        #[cfg(test)]
        observe_settlement_effects(domain, &effects.effects[base..]);
    }

    pub(super) fn prefix_consistent(
        &self,
        domain: ObjectDomain,
        frontier: u64,
        open: &[CallKey],
    ) -> bool {
        if open.len() > self.limits.pending_calls {
            return false;
        }
        let state = &self.domains[&domain];
        let listed: BTreeSet<CallKey> = open.iter().copied().collect();
        for key in &listed {
            let Some(token) = state.keys.get(key) else {
                return false;
            };
            let call = &self.pending[token];
            if call.begin > frontier || call.end_cut().is_some_and(|end| end <= frontier) {
                return false;
            }
        }
        for token in state.keys.values() {
            let call = &self.pending[token];
            if call.fenced || call.begin > frontier {
                continue;
            }
            let open_here = call.end_cut().is_none_or(|end| end > frontier);
            if open_here && !listed.contains(&call.key) {
                return false;
            }
        }
        true
    }

    pub(super) fn accept_bootstrap(
        &mut self,
        domain: ObjectDomain,
        bootstrap: u64,
        frontier: u64,
        effects: &mut ObjectEffects,
    ) {
        let state = &self.domains[&domain];
        let unresolved_fence = state
            .keys
            .values()
            .any(|t| self.pending[t].fenced && self.pending[t].completion.is_none());
        let above = |floor: Option<u64>| floor.is_none_or(|f| bootstrap > f);
        let ok = bootstrap <= frontier
            && above(state.covered)
            && above(state.applied)
            && above(state.fence_floor)
            && state.refused_in_flight.is_none()
            && !unresolved_fence;
        if ok {
            self.domains.get_mut(&domain).expect("domain").bootstrap = Some(bootstrap);
        } else {
            self.gap_effect(effects, ObjectGap::BootstrapRefused);
        }
    }

    pub(super) fn prune(
        &mut self,
        domain: ObjectDomain,
        ledger: &mut super::super::journal::StagingLedger,
    ) {
        let tokens = self.domain_calls(domain);
        let min_unapplied = tokens
            .iter()
            .map(|t| &self.pending[t])
            .filter(|c| !c.fenced && !c.end_applied)
            .map(|c| c.begin)
            .min();
        let doomed: Vec<CallToken> = tokens
            .into_iter()
            .filter(|t| {
                let c = &self.pending[t];
                let resolved_fence = c.fenced
                    && c.completion.is_some()
                    && c.end_cut()
                        .is_some_and(|end| self.domains[&domain].covered.is_some_and(|f| end <= f));
                let settled = !c.fenced
                    && c.end_applied
                    && c.end_cut()
                        .is_some_and(|end| min_unapplied.is_none_or(|m| end < m));
                resolved_fence || settled
            })
            .collect();
        for token in doomed {
            self.remove_call(token, ledger);
        }
        // Consumed or disposed deferred records release here, so
        // their charges never pin budget past their settle.
        self.flush_deferred_releases(ledger);
    }

    // -----------------------------------------------------------------------
    // replay
    // -----------------------------------------------------------------------

    pub(super) fn session_scope(&self, session: Option<SessionIncarnation>) -> SlotScope {
        session
            .and_then(|s| self.sessions.get(&s))
            .map_or(SlotScope::Unknown, |r| r.scope)
    }
}
