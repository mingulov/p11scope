//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl CallerRegistry {
    pub(in crate::discovery::caller_registry) fn apply_instance(
        &mut self,
        input: AdmittedInstance,
        staged_position: Option<usize>,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let removed = self.grants.joint_grants.remove(&input.key);
        if removed.is_some() {
            self.index_grant_remove(Self::image_router_triple(&input.key));
            self.grants.origin_grant_keys.remove(&input.key);
        }
        let had_grant = removed.is_some();
        let epoch = self.grants.validate_epoch;
        let installed = removed.filter(|grant| match grant.origin {
            Some(origin) => {
                grant.application_epoch == epoch
                    && grant.application.as_ref().is_some_and(|application| {
                        Some(application.registration) == staged_position
                            && grant.registration == staged_position
                            && application.original == Some(origin)
                    })
            }
            None => cfg!(test),
        });
        // A filtered grant for an already-registered key drops its
        // exempted original silently. Name it at the drain below.
        let filtered_registered =
            had_grant && installed.is_none() && self.instance_state.by_key.contains_key(&input.key);
        let held = self
            .instance_state
            .by_key
            .get(&input.key)
            .copied()
            .map(|id| {
                let record = &self.instance_state.records[&id];
                HeldRegistration {
                    id,
                    caller: record.caller,
                    lifecycle: record.state,
                    reason: record.reason,
                }
            });
        let decision = self.registration_decision(
            RegistrationKey::Held(&input.key),
            &input.key.module,
            input.caller,
            input.boundary,
            held,
        );
        let caller = input.caller;
        match decision {
            RegistrationOutcome::Refuse(refusal) => {
                match refusal {
                    RegistrationRefusal::ProviderInstanceUnproven { module } => {
                        self.instance_gap(
                            Some(caller),
                            module,
                            InstanceReason::ProviderInstanceUnproven,
                            None,
                        );
                    }
                    RegistrationRefusal::CallerUnbound { module } => {
                        self.instance_gap(
                            Some(caller),
                            module,
                            InstanceReason::CallerUnbound,
                            None,
                        );
                    }
                    RegistrationRefusal::InstanceUnproven { module } => {
                        self.instance_gap(
                            Some(caller),
                            module,
                            InstanceReason::InstanceUnproven,
                            None,
                        );
                    }
                    RegistrationRefusal::NegativeStateCapacity { module } => {
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::NegativeStateCapacity,
                            None,
                        );
                    }
                    RegistrationRefusal::IdentityExhausted { module } => {
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::AuthorityExhausted,
                            None,
                        );
                    }
                    RegistrationRefusal::HeldCallerMismatch { module } => {
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::CallerUnbound,
                            None,
                        );
                    }
                    RegistrationRefusal::PermanentNegative { module, reason } => {
                        self.instance_gap(Some(caller), Some(module), reason, None);
                    }
                    RegistrationRefusal::HeldRetired { module, reason } => {
                        self.instance_gap(Some(caller), Some(module), reason, None);
                    }
                    RegistrationRefusal::InstanceCapacity {
                        module,
                        limit,
                        requested,
                    } => {
                        self.instance_state.refused = self.instance_state.refused.saturating_add(1);
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::InstanceCapacity,
                            Some(BudgetRefusal {
                                resource: "instances",
                                limit,
                                requested,
                            }),
                        );
                    }
                    RegistrationRefusal::NextIdOverflow { module } => {
                        self.instance_state.identity_exhausted = true;
                        #[cfg(test)]
                        self.note_instance_visits(self.instance_state.records.len());
                        let ids: Vec<_> = self.instance_state.records.keys().copied().collect();
                        for id in ids {
                            self.invalidate_instance(
                                id,
                                None,
                                InstanceReason::AuthorityExhausted,
                                false,
                                shared.as_deref_mut(),
                            );
                            self.instance_state
                                .semantics
                                .get_mut(&id)
                                .expect("retained edge")
                                .authority_exhausted = true;
                        }
                        self.instance_gap(
                            Some(caller),
                            Some(module),
                            InstanceReason::AuthorityExhausted,
                            None,
                        );
                    }
                }
                self.note_registration_refused(caller);
            }
            RegistrationOutcome::Update {
                id,
                module,
                boundary,
                reasons,
            } => {
                let record = &self.instance_state.records[&id];
                let last_seen_ns = record.last_seen_ns.max(input.observed_ns);
                if let Some(grant) = installed.as_ref() {
                    // A later birth's validated grant selects Joint for an
                    // untouched S1Only feed. Unlinked attachments route
                    // through the backstop exactly as at first
                    // registration; a touched S1Only feed keeps its mode
                    // and names the refused birth; a Joint feed ignores it.
                    if !self.journal_linked() {
                        self.instance_state.joint_backstop_routed =
                            self.instance_state.joint_backstop_routed.saturating_add(1);
                        self.disclose_joint_journal_unavailable_once();
                    } else {
                        let block = self.joint_upgrade_block(&input.key);
                        if block.is_none()
                            && self
                                .instance_state
                                .semantics
                                .get_mut(&id)
                                .expect("retained edge")
                                .feed
                                .upgrade_to_joint(&grant.receipt)
                        {
                            self.joint_feed.feed_opened();
                        } else if self.joint_reseed_eligible(&input.key)
                            || self.joint_doomed_awaiting(&input.key)
                        {
                            // Health gate: a reseed that would arm into a
                            // stuck/unauditable session stays S1Only with
                            // its wait named; the next fresh proof retries
                            // once the session proves healthy again.
                            if !self.reseed_session_healthy() {
                                self.record_gap(crate::discovery::caller_registry::RegistryGap {
                                    caller: Some(input.caller),
                                    module: Some(module),
                                    pid: None,
                                    subject:
                                        crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                                            .into(),
                                    reason: "joint_birth_reseed_session_unhealthy".into(),
                                    budget: None,
                                    units: None,
                                });
                            } else {
                                // A voided (or doomed-awaiting) feed reseeds
                                // onto the fresh receipt; the reseed
                                // disposes a doomed backlog first, counted
                                // under the segment's reason.
                                let feed = &mut self
                                    .instance_state
                                    .semantics
                                    .get_mut(&id)
                                    .expect("retained edge")
                                    .feed;
                                let backlog = if feed.reseed_doomed_awaiting() {
                                    feed.staged_len() as u64
                                } else {
                                    0
                                };
                                let reseed = feed.try_reselect_joint(&grant.receipt);
                                // Reselection disposes a doomed
                                // backlog first (releases pend):
                                // kindle the flush.
                                self.note_release_pending(id);
                                match reseed {
                                    Ok(()) => {
                                        self.joint_feed.feed_opened();
                                        self.count_lost_staged_calls(
                                            id,
                                            backlog,
                                            CallLoss::HistoryEnded,
                                        );
                                        // The voided window stays counted beside
                                        // this recovery: one row per reseed.
                                        self
                                            .record_gap(crate::discovery::caller_registry::RegistryGap {
                                            caller: Some(input.caller),
                                            module: Some(module),
                                            pid: None,
                                            subject: crate::inventory_present::JOINT_REENTRY_SUBJECT
                                                .into(),
                                            reason:
                                                crate::inventory_present::JOINT_REENTRY_COMPLETED_REASON
                                                    .into(),
                                            budget: None,
                                            units: None,
                                        });
                                    }
                                    Err(refusal)
                                        if self.instance_state.semantics[&id].feed.mode()
                                            == FeedMode::S1Only =>
                                    {
                                        // The fresh receipt names another
                                        // incarnation, a below-fence cut, or no
                                        // progress — or the ended segment's proof
                                        // is destroyed (a tainted fallback the base
                                        // marks non-resumable): it cannot reseed
                                        // this feed, so name the actual blocker.
                                        let reason = match refusal {
                                        crate::semantics_key_use::ReselectRefusal::SegmentUnresumable => {
                                            "joint_birth_segment_unresumable"
                                        }
                                        crate::semantics_key_use::ReselectRefusal::StuckBarred => {
                                            "joint_birth_reseed_stuck_barred"
                                        }
                                        _ => "joint_birth_original_mismatch",
                                    };
                                        self.record_gap(crate::discovery::caller_registry::RegistryGap {
                                        caller: Some(input.caller),
                                        module: Some(module),
                                        pid: None,
                                        subject:
                                            crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                                                .into(),
                                        reason: reason.into(),
                                        budget: None,
                                        units: None,
                                    });
                                    }
                                    Err(_) => {}
                                }
                            }
                        } else if self.instance_state.semantics[&id].feed.mode() == FeedMode::S1Only
                        {
                            // The validated birth cannot select Joint: the
                            // feed keeps S1Only, and the refused birth is
                            // named by its actual blocker (calls before the
                            // birth, lifecycle, exhaustion or feed history)
                            // instead of dropped silently.
                            self.record_gap(crate::discovery::caller_registry::RegistryGap {
                                caller: Some(input.caller),
                                module: Some(module),
                                pid: None,
                                subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
                                    .into(),
                                reason: block.unwrap_or_else(|| "joint_birth_feed_selected".into()),
                                budget: None,
                                units: None,
                            });
                        }
                    }
                } else if filtered_registered
                    && self.instance_state.semantics[&id].feed.mode() == FeedMode::S1Only
                {
                    // The grant never reached the upgrade: its staged
                    // original did not match. The exempted original was
                    // neither disposed nor consumed, so name the drop.
                    self.record_gap(crate::discovery::caller_registry::RegistryGap {
                        caller: Some(input.caller),
                        module: Some(module),
                        pid: None,
                        subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                        reason: "joint_birth_original_mismatch".into(),
                        budget: None,
                        units: None,
                    });
                }
                self.instance_state
                    .records
                    .get_mut(&id)
                    .expect("retained instance")
                    .last_seen_ns = last_seen_ns;
                if boundary.is_some_and(|b| {
                    self.instance_state.semantics[&id]
                        .boundary
                        .is_none_or(|old| b > old)
                }) {
                    self.invalidate_instance(
                        id,
                        boundary,
                        InstanceReason::SemanticLoss,
                        false,
                        shared.as_deref_mut(),
                    );
                }
                self.inherit_instance_reasons(id, reasons);
            }
            RegistrationOutcome::Accept {
                module,
                boundary,
                reasons,
                next,
            } => {
                let id = RegistryInstanceId(self.instance_state.next_id);
                self.instance_state.next_id = next;
                // The image-router index mirrors `by_key` exactly: an
                // overwrite first forgets the stale id, then the
                // fresh id files.
                if let Some(stale) = self.instance_state.by_key.insert(input.key.clone(), id) {
                    self.index_key_remove(&input.key, stale);
                }
                self.index_key_insert(&input.key, id);
                // Feed selection, once at registration: an installed Joint
                // receipt selects Joint (consumed — one receipt, one feed);
                // without one the feed stays S1Only, exactly as before.
                // OD33/R-50 backstop: a receipt on an unlinked attachment is
                // stray (the Births guard installs none), so it routes to
                // S1Only, counts, and discloses — S1 calls still reduce
                // through the normal S1Only path, never dropped.
                let stray = installed.is_some() && !self.journal_linked();
                let feed = if stray {
                    self.instance_state.joint_backstop_routed =
                        self.instance_state.joint_backstop_routed.saturating_add(1);
                    self.disclose_joint_journal_unavailable_once();
                    JointStaging::select_s1_only()
                } else {
                    JointStaging::select_joint(installed.as_ref().map(|grant| &grant.receipt))
                };
                if feed.mode() == FeedMode::Joint {
                    self.joint_feed.feed_opened();
                }
                self.instance_state.records.insert(
                    id,
                    InstanceRecord {
                        id,
                        key: input.key,
                        caller: input.caller,
                        module,
                        state: InstanceLifecycle::Observed,
                        reason: None,
                        first_seen_ns: input.observed_ns,
                        last_seen_ns: input.observed_ns,
                    },
                );
                self.publication
                    .instance_observed(input.caller, module, input.observed_ns);
                self.coverage.pair_changed(input.caller, module);
                self.instance_state
                    .pairs
                    .entry((input.caller, module))
                    .or_default()
                    .insert(id);
                self.instance_state.semantics.insert(
                    id,
                    InstanceSemanticRecord {
                        id,
                        caller: input.caller,
                        module,
                        api_returns: None,
                        saturated: false,
                        historical_only_returns: 0,
                        boundary: None,
                        last_reduced: None,
                        reasons: BTreeSet::from([InstanceReason::NoCalls]),
                        lossy: false,
                        semantics: None,
                        authority_exhausted: false,
                        feed,
                    },
                );
                if boundary.is_some() {
                    self.invalidate_instance(
                        id,
                        boundary,
                        InstanceReason::SemanticLoss,
                        false,
                        shared,
                    );
                }
                self.inherit_instance_reasons(id, reasons);
            }
        }
    }

    pub(super) fn inherit_instance_reasons(&mut self, id: RegistryInstanceId, reasons: u32) {
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained semantic edge");
        for reason in InstanceReason::ALL {
            if reasons & reason.bit() != 0 {
                state.reasons.insert(*reason);
                state.lossy = true;
            }
        }
    }

    /// Apply one admitted call at its instance. Every admitted call comes
    /// through here once, so this is where one without key details counts.
    pub(in crate::discovery::caller_registry) fn apply_instance_call(
        &mut self,
        mut input: AdmittedInstanceCall,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        self.reduce_instance_call(&mut input, ledger);
        self.note_lost_beginning(&input);
        if let Some(why) = input.details_lost {
            let module = self.records.module_id(&input.key.module);
            self.count_lost_calls(input.caller, module, 1, why);
        }
        if input.mechanism_hidden {
            let gap = RegistryGap {
                caller: Some(input.caller),
                module: self.records.module_id(&input.key.module),
                pid: None,
                subject: "mechanism number not shown".to_string(),
                reason: "a mechanism number that is not in the list of known mechanisms"
                    .to_string(),
                budget: None,
                units: None,
            };
            self.apply_note_now(
                gap,
                crate::discovery::caller_registry::NoteKind::MechanismNotShown,
            );
        }
    }

    /// Every admitted call passes here, however it ended. One without its
    /// beginning that does not wait for the journal is a doubt about the
    /// handles at once; one that waits carries the doubt with it.
    fn note_lost_beginning(&mut self, input: &AdmittedInstanceCall) {
        if input.joint_resource.is_some() {
            return;
        }
        let Some(id) = self.instance_state.by_key.get(&input.key) else {
            return;
        };
        let Some(record) = self.instance_state.semantics.get_mut(id) else {
            return;
        };
        record
            .feed
            .note_lost_beginning(&input.facts, input.position.ordinal);
    }

    fn reduce_instance_call(
        &mut self,
        input: &mut AdmittedInstanceCall,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let Some(id) = self.instance_state.by_key.get(&input.key).copied() else {
            self.count_refused_instance_call(input.caller);
            // It gets no row, so no other cause may stand for it.
            input.details_lost = Some(CallLoss::InstanceRefused);
            self.instance_gap(
                Some(input.caller),
                self.records.module_id(&input.key.module),
                InstanceReason::InstanceUnproven,
                None,
            );
            return;
        };
        let record = &self.instance_state.records[&id];
        let module = record.module;
        if record.caller != input.caller || input.position.domain != input.key.domain {
            self.count_refused_instance_call(input.caller);
            // It gets no row, so no other cause may stand for it.
            input.details_lost = Some(CallLoss::InstanceRefused);
            self.instance_gap(
                Some(input.caller),
                Some(module),
                InstanceReason::CallerUnbound,
                None,
            );
            return;
        }
        // Diagnostic settlement latency: every call past the
        // pre-application refusals is applied (api_returns counts
        // this same population), so record its ENTRY-to-application
        // delay here. One branch when the diagnostic is off.
        self.settlement_latency
            .call_applied(input.facts.ts_ns, super::now_ns);
        let retired = record.state == InstanceLifecycle::Retired;
        let state = &self.instance_state.semantics[&id];
        let historical = if self.instance_state.negative_exhausted {
            Some(InstanceReason::NegativeStateCapacity)
        } else if state.authority_exhausted || self.instance_state.identity_exhausted {
            Some(InstanceReason::AuthorityExhausted)
        } else if record.state == InstanceLifecycle::Retired {
            Some(record.reason.unwrap_or(InstanceReason::InstanceRetired))
        } else if let ReductionPermission::HistoricalOnly(reason) = input.permission {
            Some(reason)
        } else if state.boundary.is_some_and(|b| input.position.ordinal <= b) {
            Some(InstanceReason::BeforeSemanticBoundary)
        } else if state
            .last_reduced
            .is_some_and(|p| input.position.ordinal <= p)
        {
            Some(InstanceReason::OutOfOrderReturn)
        } else if self
            .records
            .edge(record.caller, module)
            .is_none_or(|edge| edge.mapping != MappingState::Mapped)
        {
            Some(InstanceReason::SemanticLoss)
        } else {
            None
        };
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained semantic edge");
        let previous = state.api_returns.unwrap_or(0);
        state.api_returns = Some(previous.saturating_add(1));
        let counted = &mut self.instance_state.calls_counted;
        *counted.entry(input.key.domain).or_default() += 1;
        state.saturated |= previous == u64::MAX;
        state.reasons.remove(&InstanceReason::NoCalls);
        if let Some(reason) = historical {
            state.historical_only_returns = state.historical_only_returns.saturating_add(1);
            state.reasons.insert(reason);
            state.lossy = true;
            if retired {
                input.lose_details(CallLoss::InstanceRetired);
            }
            return;
        }
        let downgrade = if !input.facts.authorized {
            Some(InstanceReason::Unauthorized)
        } else if !input.facts.unambiguous {
            Some(InstanceReason::AmbiguousDescriptor)
        } else if input.facts.count_only {
            Some(InstanceReason::CountOnly)
        } else if !input.facts.attributable {
            Some(InstanceReason::InstanceUnproven)
        } else {
            None
        };
        if let Some(reason) = downgrade {
            self.invalidate_instance(
                id,
                Some(input.position.ordinal),
                reason,
                false,
                ledger.as_deref_mut(),
            );
            return;
        }
        let materialize = state.semantics.is_none();
        if materialize
            && self.semantic_budget.occupied() + self.instance_state.occupied
                >= self.records.limits().max_semantic_states
        {
            self.instance_state.semantic_refused =
                self.instance_state.semantic_refused.saturating_add(1);
            self.invalidate_instance(
                id,
                Some(input.position.ordinal),
                InstanceReason::SemanticStateCapacity,
                false,
                ledger.as_deref_mut(),
            );
            self.instance_gap(
                Some(input.caller),
                Some(module),
                InstanceReason::SemanticStateCapacity,
                Some(BudgetRefusal {
                    resource: "instance_semantic_state",
                    limit: self.records.limits().max_semantic_states,
                    requested: self.semantic_budget.occupied() + self.instance_state.occupied + 1,
                }),
            );
            return;
        }
        if materialize {
            let reducer = match EdgeSemantics::with_resources(&self.semantic_resources) {
                Ok(reducer) => reducer,
                Err(refusal) => {
                    self.refuse_instance_resource(
                        id,
                        input,
                        module,
                        refusal,
                        ledger.as_deref_mut(),
                    );
                    return;
                }
            };
            self.instance_state
                .semantics
                .get_mut(&id)
                .expect("retained edge")
                .semantics = Some(reducer);
            self.instance_state.occupied += 1;
        }
        // Once a Joint feed activates capture-wide accounting, every
        // S1 reduction keeps teeing its effects, including after an
        // ordered fallback before the first seal/failure delivery.
        // The latch carries no object or publication authority.
        let joint_path = self.joint_feed.accounting();
        let linked = self.journal_linked();
        let refused = if joint_path {
            self.reduce_with_joint_path(id, input, ledger.as_deref_mut())
        } else {
            let state = self
                .instance_state
                .semantics
                .get_mut(&id)
                .expect("retained edge");
            // A linked Joint lane whose feeds never reached Joint (no
            // birth landed yet) still counts each direct key call
            // once, under the reason that kept it from attribution
            // (`started_before_attach`, or `not_in_key_tracking` once
            // the rows are read, for a feed without a witnessed birth):
            // without this the whole section read
            // `unavailable` with the observed calls unaccounted.
            if linked && state.feed.note_direct_reduction(&input.facts.function) {
                input.lose_details(CallLoss::HistoryEnded);
            }
            state
                .semantics
                .as_mut()
                .expect("materialized above")
                .observe_with_resources(&input.facts)
        };
        let refused = match refused {
            Ok(refused) => refused,
            Err(refusal) => {
                self.refuse_instance_resource(id, input, module, refusal, ledger);
                return;
            }
        };
        if let Some(cause) = input.plain_s1_cause() {
            // The admission could not be certified as Joint evidence, so
            // it reduced S1-direct on either path (capture-wide Joint
            // accounting may still be inactive before the first Joint
            // feed). Count the one lost per-key detail for its caller
            // under the exact cause. The reduction happens while this
            // publication applies, so publish the gap now (a staged gap
            // would trail its call by one pass). Historical, downgrade,
            // capacity and reducer refusals return before this point and
            // keep their own counted reasons.
            self.push_gap(RegistryGap {
                caller: Some(input.caller),
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.into(),
                reason: cause.reason().into(),
                budget: None,
                units: None,
            });
        }
        let state = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained edge");
        state.last_reduced = Some(input.position.ordinal);
        self.instance_state.semantic_refused =
            self.instance_state.semantic_refused.saturating_add(refused);
        let record = self
            .instance_state
            .records
            .get_mut(&id)
            .expect("retained instance");
        record.state = InstanceLifecycle::Observed;
        record.reason = None;
        record.last_seen_ns = record.last_seen_ns.max(input.facts.ts_ns);
    }
}
