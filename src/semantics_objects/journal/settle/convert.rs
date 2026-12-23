//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/settle.rs

use super::*;

impl JournalAdapter {
    /// Register, convert (refused, begins, terminals, abandonments),
    /// settle, prune. Infallible by construction; a model surprise taints
    /// the key and fails the seal closed.
    #[allow(clippy::too_many_arguments)] // The validated domain carries its prepaid replay storage and its classified disposals.
    pub(in crate::semantics_objects::journal) fn convert_and_settle(
        &mut self,
        model: &mut ObjectSemantics,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        model_fence: Option<u64>,
        mut replay: Option<ReplayPreparation>,
        disposable: &BTreeSet<JournalNativeKey>,
    ) -> Result<SealSuccess, SealFailure> {
        let image = (key.cookie, key.exec);
        let live = self.live_keys_for_image(image);
        let domain = ObjectDomain::sealed(&bootstrap.proof());
        let mut effects = ObjectEffects::default();
        if model.register_domain(domain).is_err() {
            self.surprise_taint_key(key);
            return Err(SealFailure {
                take_failed: None,
                gap: JournalGap::ModelRefused,
                effects,
                h3_voided: None,
                fence: None,
                scope: SealFailureScope::Unqualified,
            });
        }
        self.domains
            .keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .model_registered = true;
        // This key's refused begins first: the model records each cut
        // exactly like its own capacity refusal, then a single
        // lost-outcome bound clears them once every refused begin is
        // corroborated. Conversion consumes one claim count per
        // refused begin; a sibling's refusals stay staged.
        #[cfg(test)]
        self.note_seal_apply_visits(self.staged.refused.len());
        let mut refused_cuts: Vec<u64> = self
            .staged
            .refused
            .iter()
            .filter(|refused| {
                refused.cut <= frontier && self.refused_converts_here(key, &live, refused)
            })
            .map(|refused| refused.cut)
            .collect();
        refused_cuts.sort_unstable();
        #[cfg(test)]
        self.note_seal_apply_visits(refused_cuts.len());
        for cut in &refused_cuts {
            let start = effects.effects.len();
            let refused_effects = model.note_refused_begin(
                domain,
                RefCut::sealed(ConsumptionOrdinal(*cut)),
                &mut self.ledger,
            );
            effects.effects.extend(refused_effects.effects);
            if let Some(replay) = &mut replay {
                replay.conversion(*cut, start..effects.effects.len());
            }
        }
        if !refused_cuts.is_empty() {
            #[cfg(test)]
            self.note_seal_apply_visits(self.staged.refused.len().saturating_mul(2));
            let upper = self
                .staged
                .refused
                .iter()
                .filter(|refused| {
                    refused.cut <= frontier && self.refused_converts_here(key, &live, refused)
                })
                .filter_map(|refused| refused.corroborated_return)
                .max();
            match upper {
                Some(upper) => {
                    let start = effects.effects.len();
                    let lost = model.outcome_lost(
                        super::super::LostOutcome::Refused(
                            domain,
                            RefCut::sealed(ConsumptionOrdinal(upper)),
                        ),
                        &mut self.ledger,
                    );
                    effects.effects.extend(lost.effects);
                    if let Some(replay) = &mut replay {
                        replay.conversion(upper, start..effects.effects.len());
                    }
                    // The model fences this upper too; the adapter keeps
                    // the running maximum so the bootstrap rule stays
                    // sufficient on its own evidence.
                    let retained = self.domains.keys.edit().get_mut(&key).expect("sealed key");
                    retained.bounded_upper =
                        Some(retained.bounded_upper.map_or(upper, |kept| kept.max(upper)));
                }
                None => {
                    self.surprise_taint_key(key);
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                }
            }
            let mut consumed = Vec::new();
            let mut kept = Vec::with_capacity(self.staged.refused.len());
            for refused in self.staged.refused.iter() {
                if refused.cut <= frontier && self.refused_converts_here(key, &live, refused) {
                    consumed.push(*refused);
                } else {
                    kept.push(*refused);
                }
            }
            *self.staged.refused.edit() = kept;
            #[cfg(test)]
            self.note_seal_apply_visits(consumed.len());
            for refused in &consumed {
                self.retained_refused_dec(refused);
                self.consume_claim(&refused.identity(), key);
            }
        }
        // This key's begins in cut order, then their terminals. A
        // sibling's begins stay staged for their own seal.
        #[cfg(test)]
        self.note_seal_apply_visits(self.staged.open.len());
        let mut begins: Vec<(JournalNativeKey, u64)> = self
            .staged
            .open
            .iter()
            .filter(|(_, entry)| {
                entry.begin_ordinal <= frontier && self.converts_here(key, &live, entry)
            })
            .map(|(key, entry)| (*key, entry.begin_ordinal))
            .collect();
        begins.sort_by_key(|(_, ordinal)| *ordinal);
        let mut settled = replay
            .as_mut()
            .map_or_else(Vec::new, ReplayPreparation::take_calls);
        #[cfg(test)]
        self.note_seal_apply_visits(begins.len());
        for (native, _) in begins {
            let entry = *self.staged.open.get(&native).expect("staged begin");
            // The exact physical invocation has one qualified H0
            // claim. Whole-quantum validation preceded any refusal
            // burn/model mutation; no FIFO/rank inference assigns it.
            // A missing claim is an invariant refusal, never a ticket
            // minted from another invocation.
            let identity = identity_of_begin(&entry.begin);
            let Some(claim) = self.peek_claim(&identity, key) else {
                self.surprise_taint_key(key);
                return Err(SealFailure {
                    take_failed: None,
                    gap: JournalGap::ModelRefused,
                    effects,
                    h3_voided: None,
                    fence: None,
                    scope: SealFailureScope::Unqualified,
                });
            };
            let ticket = JournalTicket(claim.admission);
            let origin = origin_of(domain, entry.begin_ordinal, ticket, &entry.begin);
            let function = entry.function;
            let call_key = CallKey::sealed(ticket);
            // C2 already established attribution above. The pending model
            // copy adds its own physical charge to this exact retained H8
            // operation. Keep the OpenEntry's charge until actual removal.
            let Some(resource) = self.ledger.h8_reservation(entry.begin_ordinal) else {
                return Err(SealFailure {
                    take_failed: None,
                    gap: JournalGap::ResourceUnavailable,
                    effects,
                    h3_voided: None,
                    fence: None,
                    scope: SealFailureScope::Unqualified,
                });
            };
            let start = effects.effects.len();
            let (admitted, begin_effects) =
                model.begin_with_resource(origin, &mut self.ledger, &resource);
            effects.effects.extend(begin_effects.effects);
            if let Some(replay) = &mut replay {
                replay.conversion(entry.begin_ordinal, start..effects.effects.len());
            }
            match admitted {
                Ok(token) => {
                    let popped = self.consume_claim(&identity, key);
                    debug_assert_eq!(popped, Some(claim));
                    let (session, mechanism) = sealed_fingerprint(&entry.begin);
                    self.retained_member_dec(identity, RetainedMember::Open(native));
                    let mut entry = self.staged.open.get_mut(&native).expect("staged begin");
                    // The claim leaves the store here: a negative return
                    // it carried stays with the original as disposal
                    // evidence (the flag only ever sets).
                    entry.negative_return |=
                        !super::super::state::return_leaves_no_lifecycle_effect(function, claim.rv);
                    entry.converted_ticket = Some(token);
                    entry.converted_for = Some(key);
                    entry.call_key = Some(call_key);
                    // A per-call disposal settles nothing in the legacy
                    // delta; the frozen replay table still carries it
                    // (retained originals below) for its terminal step.
                    if disposable.contains(&native) {
                        continue;
                    }
                    settled.push(SealedCall {
                        ticket: token,
                        key: call_key,
                        function,
                        begin_cut: entry.begin_ordinal,
                        end_cut: None,
                        abandoned: false,
                        session,
                        mechanism,
                        // Begin-only entry: no terminal yet, so no
                        // trailer (terminal deltas attach below).
                        length: None,
                    });
                }
                Err(_) => {
                    self.surprise_taint_key(key);
                    // The unconverted OpenEntry still owns its original
                    // role/charge; refusal never erased or recreated it.
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                }
            }
        }
        // Populate the same current delta before terminal actions, while
        // every converted original still exists. Newly converted BEGINs are
        // already begin-ordered; search only that unchanged prefix, then append
        // older fresh terminals once. This avoids a scan per terminal.
        let converted_begins = settled.len();
        #[cfg(test)]
        self.note_seal_apply_visits(self.staged.open.len());
        for (native, entry) in self
            .staged
            .open
            .iter()
            .filter(|(_, entry)| entry.converted_for == Some(key))
        {
            let end = entry
                .end
                .filter(|staged| staged.ordinal <= frontier && !entry.end_converted);
            // A per-call disposal settles nothing in the legacy delta;
            // the frozen replay table below still carries its original.
            if disposable.contains(native) {
                continue;
            }
            let abandoned = entry.abandon.is_some_and(|staged| {
                staged.ordinal <= frontier
                    && staged.abandon.reason() == JOURNAL_REASON_SYNC_RETURN_RESULT_LOST
            });
            if end.is_none() && !abandoned {
                continue;
            }
            if let Ok(index) = settled[..converted_begins]
                .binary_search_by_key(&entry.begin_ordinal, |summary| summary.begin_cut)
            {
                settled[index].end_cut = end.map(|staged| staged.ordinal);
                settled[index].abandoned = abandoned;
                settled[index].length = sealed_length(end);
            } else {
                let (session, mechanism) = sealed_fingerprint(&entry.begin);
                settled.push(SealedCall {
                    ticket: entry.converted_ticket.expect("converted original"),
                    key: entry.call_key.expect("converted original key"),
                    function: entry.function,
                    begin_cut: entry.begin_ordinal,
                    end_cut: end.map(|staged| staged.ordinal),
                    abandoned,
                    session,
                    mechanism,
                    length: sealed_length(end),
                });
            }
        }
        // Terminal deltas append after this seal's conversions; restore
        // the begin-cut order the prefix promises H9.
        settled.sort_unstable_by_key(|summary| summary.begin_cut);
        let settled_len = settled.len();
        if let Some(replay) = &mut replay {
            #[cfg(test)]
            self.note_seal_apply_visits(self.staged.open.len());
            let retained = self
                .staged
                .open
                .values()
                .filter(|entry| entry.converted_for == Some(key))
                .map(|entry| {
                    let (session, mechanism) = sealed_fingerprint(&entry.begin);
                    SealedCall {
                        ticket: entry.converted_ticket.expect("converted original"),
                        key: entry.call_key.expect("converted original key"),
                        function: entry.function,
                        begin_cut: entry.begin_ordinal,
                        end_cut: entry
                            .end
                            .filter(|staged| staged.ordinal <= frontier)
                            .map(|staged| staged.ordinal),
                        abandoned: entry
                            .abandon
                            .is_some_and(|staged| staged.ordinal <= frontier),
                        session,
                        mechanism,
                        length: sealed_length(
                            entry.end.filter(|staged| staged.ordinal <= frontier),
                        ),
                    }
                });
            if !replay.freeze_calls(&mut settled, retained) {
                return Err(SealFailure {
                    effects,
                    ..self.failure(JournalGap::ModelRefused)
                });
            }
        }
        // Table metadata is now stable. Only the actual actions below and
        // actual settlement can mint End/BoundedLoss step permissions.
        // Terminals for this key's converted begins: ends complete,
        // bounded abandonments dispose through the lost-outcome bound.
        // A sibling's converted terminals belong to its own seal.
        #[cfg(test)]
        self.note_seal_apply_visits(self.staged.open.len());
        let mut terminals: Vec<(JournalNativeKey, u64)> = Vec::new();
        for (native, entry) in &self.staged.open {
            if entry.converted_for != Some(key) {
                continue;
            }
            if let Some(staged) = entry.end
                && staged.ordinal <= frontier
            {
                terminals.push((*native, staged.ordinal));
            }
            if let Some(staged) = entry.abandon
                && staged.ordinal <= frontier
            {
                terminals.push((*native, staged.ordinal));
            }
        }
        terminals.sort_by_key(|(_, ordinal)| *ordinal);
        #[cfg(test)]
        self.note_seal_apply_visits(terminals.len());
        for (native, _) in terminals {
            let entry = *self.staged.open.get(&native).expect("staged terminal");
            let token = entry.converted_ticket.expect("converted begin");
            if let Some(staged) = entry.end
                && staged.ordinal <= frontier
                && !entry.end_converted
            {
                let completed = completed_of(staged.ordinal, entry.function, &staged.end);
                let start = effects.effects.len();
                let applied = model.complete(token, completed, &mut self.ledger);
                effects.effects.extend(applied.effects);
                if let Some(replay) = &mut replay {
                    replay.conversion(staged.ordinal, start..effects.effects.len());
                }
                self.staged
                    .open
                    .get_mut(&native)
                    .expect("staged terminal")
                    .end_converted = true;
            }
            if let Some(staged) = entry.abandon
                && staged.ordinal <= frontier
                && staged.abandon.reason() == JOURNAL_REASON_SYNC_RETURN_RESULT_LOST
            {
                let Some(at) = entry.corroborated_return else {
                    self.surprise_taint_key(key);
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                };
                let start = effects.effects.len();
                let lost = model.outcome_lost(
                    super::super::LostOutcome::Ticket(
                        token,
                        RefCut::sealed(ConsumptionOrdinal(at)),
                    ),
                    &mut self.ledger,
                );
                effects.effects.extend(lost.effects);
                if let Some(replay) = &mut replay {
                    replay.bounded_loss(
                        entry.call_key.expect("converted loss subject"),
                        token,
                        at,
                        start..effects.effects.len(),
                    );
                }
                let retained = self.domains.keys.edit().get_mut(&key).expect("sealed key");
                retained.bounded_upper =
                    Some(retained.bounded_upper.map_or(at, |kept| kept.max(at)));
            }
            // An effect-free unbounded abandonment the partition cleared
            // disposes here, per call: the model releases its ticket with
            // a named loss gap, and the replay builder records that span
            // as the call's own terminal step, so the exact staged head
            // reaches a disposition and no effect lies outside a step.
            // The prune below drops the original; its late terminal stays
            // expected-absent.
            if let Some(staged) = entry.abandon
                && staged.ordinal <= frontier
                && disposable.contains(&native)
            {
                let start = effects.effects.len();
                let Some(lost) = model.dispose_abandoned_per_call(Some(token), &mut self.ledger)
                else {
                    self.surprise_taint_key(key);
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                };
                effects.effects.extend(lost.effects);
                if let Some(replay) = &mut replay {
                    replay.call_loss(
                        entry.call_key.expect("converted loss subject"),
                        token,
                        staged.ordinal,
                        start..effects.effects.len(),
                    );
                }
                self.note_derived_absence(entry.image, native, entry.function);
            }
        }
        // Settle the covered history under this bootstrap. The open
        // list is cumulative over this key's converted entries,
        // mirroring the model's rule exactly: converted calls with no
        // terminal at or below the frontier. A per-seal list would omit
        // calls held across seals and contradict the settlement; a
        // sibling's opens belong to its own prefix.
        #[cfg(test)]
        self.note_seal_apply_visits(self.staged.open.len());
        let open: Vec<CallKey> = self
            .staged
            .open
            .values()
            .filter(|entry| {
                entry.converted_for == Some(key)
                    && entry.end.is_none_or(|staged| staged.ordinal > frontier)
                    && entry.abandon.is_none_or(|staged| staged.ordinal > frontier)
            })
            .map(|entry| entry.call_key.expect("converted open has a key"))
            .collect();
        let mut prefix = SealedObjectPrefix {
            domain,
            frontier,
            birth_cut: bootstrap.birth_cut(),
            bootstrap: model_fence,
            settled,
            settled_len,
            replay_steps: Vec::new(),
            replay_index: None,
            open,
        };
        // Settlement appends to the retained vector in place: the
        // result bound covers it, and no second settlement-sized
        // vector is ever held beside it.
        let offset = effects.effects.len();
        // Settlement walks the converted calls once (the model's own
        // per-call work is outside this meter).
        #[cfg(test)]
        self.note_seal_apply_visits(prefix.settled.len());
        match &mut replay {
            Some(replay) => model.settle_recorded_into(
                CompleteInputPrefix::sealed(&prefix),
                &mut self.ledger,
                &mut effects,
                &mut |transition, span| replay.settlement(transition, span, offset),
            ),
            None => model.settle_recorded_into(
                CompleteInputPrefix::sealed(&prefix),
                &mut self.ledger,
                &mut effects,
                &mut |_, _| {},
            ),
        }
        let applied = &effects.effects[offset..];
        let ended = applied.iter().any(|effect| {
            matches!(
                effect,
                ObjectEffect::Gap {
                    reason: ObjectGap::DomainEnded
                }
            )
        });
        // A seal whose required authority the model rejected is refused,
        // never succeeded-with-rejection: no frontier advance, no pin,
        // no pruning. The key is not tainted — staged inputs stay for a
        // later seal once authority clears (new history can raise the
        // floors past a moved model floor).
        let rejected = applied.iter().any(|effect| {
            matches!(
                effect,
                ObjectEffect::Gap {
                    reason: ObjectGap::BootstrapRefused | ObjectGap::PrefixContradiction
                }
            )
        });
        if ended {
            let lived = self.key_is_live(key);
            self.domains
                .keys
                .edit()
                .get_mut(&key)
                .expect("sealed key")
                .era_ended = true;
            self.note_ended_mark(key);
            self.claim_store.claims_prune_dirty |= lived;
            return Err(SealFailure {
                take_failed: None,
                gap: JournalGap::DomainEnded,
                effects,
                h3_voided: None,
                fence: None,
                scope: SealFailureScope::Unqualified,
            });
        }
        if rejected {
            return Err(SealFailure {
                take_failed: None,
                gap: JournalGap::ModelRefused,
                effects,
                h3_voided: None,
                fence: None,
                scope: SealFailureScope::Unqualified,
            });
        }
        if let Some(replay) = replay {
            let Some((steps, index)) = replay.finish(effects.effects.len()) else {
                return Err(SealFailure {
                    effects,
                    ..self.failure(JournalGap::ModelRefused)
                });
            };
            prefix.replay_steps = steps;
            prefix.replay_index = Some(index);
        }
        debug_assert!(prefix.settled_len <= prefix.settled.len());
        self.domains
            .keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .sealed_through = frontier;
        if model.domain_completed(domain) {
            self.domains
                .keys
                .edit()
                .get_mut(&key)
                .expect("sealed key")
                .era_completed = true;
        }
        self.domains
            .keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .bootstraps
            .insert(bootstrap.proof().era, bootstrap.birth_cut());
        self.prune_settled(key, frontier);
        Ok(SealSuccess { prefix, effects })
    }
}
