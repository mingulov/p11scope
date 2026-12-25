//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_count_eligibility.rs
//!
//! Count ownership: ordinary views, candidates and advancing.

use super::*;

impl CountOwnership {
    /// Three bounded lookups also provide ordinary continuity and origin. A
    /// newly registered summary has no completed owner yet; its first result
    /// can only preserve the token for Sole, never for Shared/Unknown.
    pub(in crate::discovery::engine::inventory_coordinator) fn ordinary_view(
        &self,
        caller: CallerId,
        object: u32,
    ) -> OrdinaryView<'_> {
        let mut view = OrdinaryView {
            candidate: None,
            sequence: 0,
            startup: false,
            initial_metadata_refused: false,
            revocation_cause: RevocationCause::None,
            last_cause: RevocationCause::None,
            raw_sequence: 0,
            initial_fresh: false,
            origin_after: None,
        };
        let Some(summary) = self.summaries.get(&(caller, object)) else {
            return view;
        };
        view.revocation_cause = summary.revocation_cause;
        view.last_cause = summary.last_cause;
        view.raw_sequence = summary.ordinary_sequence;
        let slot = self.callers.get(&caller);
        let index = self.index.as_ref();
        view.initial_metadata_refused = summary.ordinary_sequence == 1
            && summary.result_caller_epoch.is_none()
            && !summary.finished
            && self.pass.is_some()
            && slot.is_some_and(|slot| {
                slot.live
                    && slot.epoch.is_some()
                    && slot.newest_accepted_post == 0
                    && slot.last_authority_failure == 0
                    && slot.active.is_none()
                    && slot.processing.is_none()
                    && slot.waiting.is_none()
            })
            && index.is_some_and(|index| {
                index.refused && !index.unknown && index.revision.sequence().is_some()
            });
        let startup = summary.ordinary_sequence == 1
            && summary.result_caller_epoch.is_none()
            && !summary.finished
            && self.pass.is_some()
            && slot.is_none_or(|slot| {
                slot.live
                    && slot.epoch.is_some()
                    && self.pass.is_some()
                    && slot.newest_accepted_post == 0
                    && slot.last_authority_failure == 0
                    && slot.active.is_none()
                    && slot.processing.is_none()
                    && slot.waiting.is_none()
            })
            && index.is_none_or(|index| {
                !index.refused && !index.unknown && index.last_authority_failure == 0
            });
        if startup {
            view.sequence = 1;
            view.startup = true;
            return view;
        }
        // A newly registered summary has no completed owner yet, so its
        // first result cannot contradict any earlier one. When the slot and
        // the membership index are clean, the origin sequence is the initial
        // sequence even though scan evidence already flows and the bounded
        // index may still be building: any later invalidation (a non-sole
        // result, a failure, a carrier change) still revokes continuity
        // through the sequence. Without this, every pair whose first count
        // stages after catalog observations exist takes checkpoint 0 and can
        // never count ordinarily, so steady sole growth is fenced. The
        // bypass covers only the caller's own initial accepted scan: once
        // an authoritative scan has been replaced, a summary registered
        // afterwards never classified the replaced scan, which may have
        // proven a transient Shared or absence inside the growth window,
        // so such pairs keep the accepted-scan POST guard below and fence.
        let initial_fresh = summary.ordinary_sequence == 1
            && summary.result_caller_epoch.is_none()
            && !summary.finished;
        if initial_fresh
            && self.pass.is_some()
            && slot.is_some_and(|slot| {
                slot.live
                    && slot.last_authority_failure == 0
                    && (slot.replaced_until == 0 || slot.replaced_until < summary.first_call)
            })
            && index.is_none_or(|index| {
                !index.refused && !index.unknown && index.last_authority_failure == 0
            })
        {
            view.sequence = 1;
            view.initial_fresh = true;
            view.origin_after = slot.map(|slot| slot.newest_accepted_post);
            return view;
        }
        let Some(slot) = slot.filter(|slot| {
            slot.live
                && slot.valid
                && slot.epoch.is_some()
                && slot.seen_pass == self.pass
                && self.pass.is_some()
                && slot.processing.is_none()
                && slot.waiting.is_none()
        }) else {
            return view;
        };
        let Some(index) = index.filter(|index| {
            index.complete
                && !index.refused
                && !index.unknown
                && slot.queued_revision == Some(index.revision)
        }) else {
            return view;
        };
        if summary.finished
            && !summary.stale
            && summary.caller_epoch == slot.epoch
            && summary.revision == Some(index.revision)
        {
            view.candidate = Some(&summary.result);
        }
        let initial = summary.result_caller_epoch.is_none()
            && !summary.finished
            && summary.ordinary_sequence == 1;
        // A stale retained Sole backs ordinary continuity (the confirmed
        // refresh arm still needs its own present-tense proof to stage),
        // but it is never served as the current candidate above.
        if (initial
            || matches!(view.candidate, Some(CurrentCandidates::Sole { .. }))
            || summary.stale && matches!(summary.result, CurrentCandidates::Sole { .. }))
            && !summary
                .unconsumed_failure(slot.last_authority_failure, index.last_authority_failure)
        {
            view.sequence = summary.ordinary_sequence;
            // Equivalent receipts retain the earliest active scan. The newest
            // fully accepted receipt's POST is still required at first staging.
            view.origin_after = Some(slot.newest_accepted_post);
        }
        view
    }

    pub(super) fn known_candidates(
        &self,
        caller: CallerId,
        object: u32,
    ) -> Option<&CurrentCandidates> {
        let slot = self.callers.get(&caller).filter(|slot| {
            slot.live
                && slot.valid
                && slot.epoch.is_some()
                && slot.seen_pass == self.pass
                && self.pass.is_some()
                && slot.processing.is_none()
                && slot.waiting.is_none()
        })?;
        let index = self
            .index
            .as_ref()
            .filter(|index| index.complete && !index.refused && !index.unknown)?;
        if slot.queued_revision != Some(index.revision) {
            return None;
        }
        self.summaries
            .get(&(caller, object))
            .filter(|summary| {
                summary.finished
                    && !summary.stale
                    && summary.caller_epoch == slot.epoch
                    && summary.revision == Some(index.revision)
            })
            .map(|summary| &summary.result)
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn candidates(
        &self,
        caller: CallerId,
        object: u32,
    ) -> CurrentCandidates {
        self.known_candidates(caller, object)
            .cloned()
            .unwrap_or(CurrentCandidates::Unknown)
    }

    /// Borrow the existing indexed result without cloning a module/path for
    /// every already-processed native update.
    #[cfg(test)]
    pub(in crate::discovery::engine::inventory_coordinator) fn sole(
        &self,
        caller: CallerId,
        object: u32,
    ) -> Option<(&ModuleKey, OwnershipEpoch)> {
        match self.known_candidates(caller, object)? {
            CurrentCandidates::Sole { module, epoch, .. } => Some((module, *epoch)),
            _ => None,
        }
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn advance(
        &mut self,
        attach: &InventoryAttachSet,
        registry: &CallerRegistry,
        budget: &mut RecoveryWorkBudget,
    ) {
        self.invalidate_memberships(attach.count_revision());
        let total_limit = budget.limit;
        budget.limit_visits((budget.visited + 16).min(total_limit));
        while budget.remaining() > 0 {
            if let Some(cleanup) = self.cleanup.front_mut() {
                budget.visit();
                cleanup.modules.pop();
                // Vec retains its buffer until reclamation completes. Keep all
                // reserved cells charged, even after individual keys were freed.
                if cleanup.modules.is_empty() {
                    self.associations -= cleanup.cells;
                    self.cleanup.pop_front();
                }
                continue;
            }
            if let Some(index) = &mut self.stale_index {
                if let Some((&object, members)) = index.objects.first_key_value() {
                    budget.visit();
                    if members.modules.is_empty() {
                        index.objects.remove(&object);
                    } else {
                        index
                            .objects
                            .get_mut(&object)
                            .expect("indexed object")
                            .modules
                            .pop_first();
                    }
                    index.cells -= 1;
                    continue;
                }
                self.stale_index = None;
                continue;
            }
            break;
        }
        budget.limit_visits(total_limit);
        let rebuilding_allowed = self.stale_index.is_none();
        if let Some(index) = self
            .index
            .as_mut()
            .filter(|index| rebuilding_allowed && !index.complete && !index.refused)
        {
            // Reserve the cursor's two retained keys and a replacement clone, plus the transient
            // page and the worst-case new index cells it can introduce.
            let spare = self
                .limits
                .max_edges
                .saturating_sub(index.cells.saturating_add(3));
            let limit = (budget.remaining().min(16) / 2).min(spare / 2);
            if limit == 0 {
                if spare < 2 && budget.visit() {
                    index.refused = true;
                    index.note_failure();
                }
            } else {
                match attach.count_membership_page(index.cursor.take(), index.revision, limit) {
                    Err(_) => {
                        budget.visit();
                        index.refused = true;
                        index.note_failure();
                    }
                    Ok(page) => {
                        // Reading a page and folding its items into the index both visit them.
                        budget.spend(page.visited * 2);
                        for item in page.items {
                            match item {
                                CountMembershipItem::Endpoint { object, unknown } => {
                                    let is_new = !index.objects.contains_key(&object.index());
                                    index.objects.entry(object.index()).or_default().unknown |=
                                        unknown;
                                    index.cells += usize::from(is_new);
                                }
                                CountMembershipItem::Module { object, module } => {
                                    let key = ModuleKey::physical(
                                        module.object.device.major,
                                        module.object.device.minor,
                                        module.object.inode,
                                        Some(module.sha256),
                                        "",
                                    );
                                    let is_new = !index.objects.contains_key(&object.index());
                                    let members = index.objects.entry(object.index()).or_default();
                                    index.cells += usize::from(is_new)
                                        + usize::from(members.modules.insert(key));
                                }
                                CountMembershipItem::Unknown => {
                                    index.unknown = true;
                                    index.note_failure();
                                }
                                CountMembershipItem::Skipped => {}
                            }
                        }
                        index.cursor = page.cursor;
                        index.complete = index.cursor.is_none();
                    }
                }
            }
        }
        // One association comparison per turn, rotating over caller headers.
        budget.limit_visits((budget.visited + 16).min(total_limit));
        while budget.remaining() >= 4 && !self.observations_pending.is_empty() {
            let next = self
                .observation_after
                .and_then(|after| {
                    self.observations_pending
                        .range((Excluded(after), Unbounded))
                        .next()
                        .copied()
                })
                .or_else(|| self.observations_pending.first().copied());
            let caller = next.expect("pending caller");
            self.observation_after = Some(caller);
            budget.visit();
            let slot = self
                .callers
                .get_mut(&caller)
                .expect("retained caller header");
            let observation = slot.processing.as_mut().expect("processing observation");
            if observation.cursor < observation.modules.len() {
                budget.spend(2);
                let key = &observation.modules[observation.cursor];
                let id = registry.module_id_for(key);
                let committed_admitted = id
                    .and_then(|id| registry.module(id))
                    .is_some_and(|record| record.admission == AdmissionState::Admitted);
                if !committed_admitted
                    && observation
                        .published
                        .is_some_and(|published| registry.published_revision() <= published)
                {
                    // The projection that queued this observation staged
                    // this module's mapping — or its admission upgrade —
                    // and has not published yet: the committed registry
                    // cannot judge a module first noted, or newly
                    // admitted, by that same projection. Wait for the
                    // publication — the caller stays deferred, nothing is
                    // accepted — and judge it then; a module still not
                    // admitted after it fails authority below. Commit lag
                    // is not an authority failure: recording it would
                    // revoke ordinary origin for every later pair of this
                    // caller.
                    continue;
                }
                observation.authoritative &= matches!(
                    key,
                    ModuleKey::Physical {
                        sha256: Some(_),
                        ..
                    }
                ) && committed_admitted;
                observation.equal &= slot
                    .active
                    .as_ref()
                    .is_some_and(|active| active.modules.get(observation.cursor) == Some(key));
                observation.cursor += 1;
                continue;
            }
            if let Some(active) = slot.active.as_ref().filter(|_| slot.valid) {
                // Do not erase an accepted observation before every retained
                // caller/object summary consumes it. One charged seek/check
                // per turn advances a bounded cursor; summary work below does
                // the actual classification, even while newer work is queued.
                budget.spend(2);
                let after = slot
                    .classified_after
                    .map_or(Included((caller, 0)), |object| Excluded((caller, object)));
                if let Some((&(_, object), summary)) = self
                    .summaries
                    .range((after, Included((caller, u32::MAX))))
                    .next()
                {
                    if summary.classified(slot.epoch, active.scan.revision)
                        || summary.begins_after(active)
                    {
                        slot.classified_after = Some(object);
                    }
                    continue;
                }
            }
            let mut observation = slot.processing.take().expect("completed observation");
            budget.visit();
            if observation.authoritative {
                slot.newest_accepted_post = slot
                    .newest_accepted_post
                    .max(observation.scan.finished_ns());
            }
            let failed_authority = !observation.authoritative;
            let old = if observation.equal && slot.valid && observation.authoritative {
                observation
                    .scan
                    .comparison
                    .store(slot.epoch.unwrap_or(0), Ordering::Relaxed);
                let active = slot.active.as_mut().expect("equal valid observation");
                if active.scan.revision != observation.scan.revision {
                    // Equality preserves the caller epoch. A new membership
                    // revision still needs its own collected receipt: a later
                    // Shared→Sole result cannot borrow the earlier scan.
                    std::mem::swap(&mut active.scan, &mut observation.scan);
                    slot.classified_after = None;
                }
                Some(observation)
            } else {
                slot.epoch = slot.epoch.and_then(|epoch| epoch.checked_add(1));
                slot.classified_after = None;
                observation.scan.comparison.store(
                    slot.epoch
                        .filter(|_| observation.authoritative)
                        .unwrap_or(0),
                    Ordering::Relaxed,
                );
                observation.cursor = 0;
                let replaced = slot.active.replace(observation);
                if let Some(replaced) = replaced.as_ref().filter(|it| it.authoritative) {
                    // The equal branch above keeps the same modules and
                    // generation, so it replaces no ownership evidence
                    // and does not count here.
                    slot.replaced_until = slot.replaced_until.max(replaced.silent_after());
                }
                replaced
            };
            slot.valid = slot.live
                && slot.epoch.is_some()
                && slot
                    .active
                    .as_ref()
                    .is_some_and(|active| active.authoritative);
            if failed_authority || slot.epoch.is_none() {
                slot.last_authority_failure = slot.epoch.unwrap_or(u64::MAX);
            }
            if let Some(mut waiting) = slot.waiting.take() {
                waiting.equal = slot.active.as_ref().is_some_and(|active| {
                    active.modules.len() == waiting.modules.len()
                        && active.scan.generation() == waiting.scan.generation()
                });
                slot.processing = Some(waiting);
            } else {
                self.observations_pending.remove(&caller);
            }
            if let Some(old) = old {
                self.discard(old);
            }
        }
        budget.limit_visits(total_limit);
        let Some(index) = self
            .index
            .as_ref()
            .filter(|index| index.complete || index.refused)
        else {
            return;
        };
        // Seek, never restart an uncharged prefix; each intersection/lookup costs visits.
        while budget.remaining() >= 5 && !self.summaries.is_empty() {
            let next = self
                .summary_after
                .and_then(|after| {
                    self.summaries
                        .range((Excluded(after), Unbounded))
                        .next()
                        .map(|(&key, _)| key)
                })
                .or_else(|| self.summaries.first_key_value().map(|(&key, _)| key));
            let Some(key @ (caller, object)) = next else {
                break;
            };
            self.summary_after = Some(key);
            // Seek/caller lookup plus the constant failure/origin guards.
            budget.spend(3);
            let caller_slot = self.callers.get(&caller);
            let Some(slot) =
                caller_slot.filter(|slot| slot.live && slot.valid && slot.seen_pass == self.pass)
            else {
                if caller_slot
                    .is_none_or(|slot| !slot.live || !slot.valid || slot.seen_pass != self.pass)
                {
                    // An invalid caller cannot retain an obsolete summary's
                    // receipt forever. Reclaim one indexed summary per turn;
                    // pending healthy observations preserve comparison history.
                    let summary = self.summaries.get_mut(&key).expect("retained pair summary");
                    let startup = summary.ordinary_sequence == 1
                        && summary.result_caller_epoch.is_none()
                        && !summary.finished
                        && self.pass.is_some()
                        && caller_slot.is_none_or(|slot| {
                            slot.live
                                && slot.epoch.is_some()
                                && self.pass.is_some()
                                && slot.newest_accepted_post == 0
                                && slot.last_authority_failure == 0
                                && slot.active.is_none()
                        })
                        && index.last_authority_failure == 0;
                    if !startup {
                        summary.finish(
                            CurrentCandidates::Unknown,
                            caller_slot.and_then(|slot| slot.epoch),
                            caller_slot.map_or(u64::MAX, |slot| slot.last_authority_failure),
                            index.last_authority_failure,
                            FinishLeg::InvalidSlot,
                        );
                    }
                }
                continue;
            };
            let summary = self.summaries.get_mut(&key).expect("retained pair summary");
            let active = slot.active.as_ref();
            if active.is_some_and(|active| summary.begins_after(active)) {
                continue;
            }
            if summary.caller_epoch != slot.epoch || summary.revision != Some(index.revision) {
                summary.restart(slot.epoch, index.revision);
            }
            if summary.finished
                && !summary.stale
                && !matches!(summary.result, CurrentCandidates::Unknown)
                && !index.refused
                && !index.unknown
            {
                continue;
            }
            if summary.finished {
                summary.restart(slot.epoch, index.revision);
            }
            let members_unknown = index
                .objects
                .get(&object)
                .is_some_and(|members| members.unknown);
            let Some(members) = index.objects.get(&object).filter(|members| {
                !members.unknown
                    && !index.unknown
                    && !index.refused
                    && slot
                        .active
                        .as_ref()
                        .is_some_and(|active| active.scan.revision == index.revision)
            }) else {
                // An unknown members entry means the provider file changed
                // in place: the membership is unprovable, so this finishes
                // as a proven revocation instead of retaining the proven
                // checkpoint. It still reports the members-filter leg.
                let leg = if members_unknown {
                    FinishLeg::MembersUnknown
                } else {
                    FinishLeg::MembersFilter
                };
                summary.finish(
                    CurrentCandidates::Unknown,
                    slot.epoch,
                    slot.last_authority_failure,
                    index.last_authority_failure,
                    leg,
                );
                continue;
            };
            let observation = slot.active.as_ref().expect("valid active observation");
            let next_module = match &summary.index_after {
                Some(after) => members.modules.range((Excluded(after), Unbounded)).next(),
                None => members.modules.first(),
            };
            if let Some(module) = next_module {
                budget.spend(2);
                let observed = observation.modules.get(summary.observation_cursor);
                match observed.map(|observed| module.cmp(observed)) {
                    Some(std::cmp::Ordering::Greater) => {
                        summary.observation_cursor += 1;
                    }
                    Some(std::cmp::Ordering::Equal) => {
                        let valid = registry
                            .module_id_for(module)
                            .and_then(|id| registry.module(id).zip(registry.edge(caller, id)))
                            .is_some_and(|(module, edge)| {
                                module.admission == AdmissionState::Admitted
                                    && edge.mapping == MappingState::Mapped
                                    && !edge.double_loaded
                            });
                        if !valid {
                            summary.finish(
                                CurrentCandidates::Unknown,
                                slot.epoch,
                                slot.last_authority_failure,
                                index.last_authority_failure,
                                FinishLeg::InvalidEdge,
                            );
                            continue;
                        }
                        if summary.candidate.is_some() {
                            summary.shared = true;
                        } else {
                            summary.candidate = Some(module.clone());
                        }
                        summary.observation_cursor += 1;
                        summary.index_after = Some(module.clone());
                    }
                    _ => {
                        summary.index_after = Some(module.clone());
                    }
                }
                continue;
            }
            summary.index_after = None;
            let result = if summary.shared {
                CurrentCandidates::Shared
            } else if let Some(module) = summary.candidate.take() {
                // A changed observed candidate set, not a newer timestamp, defines the epoch.
                let unchanged = summary.result_caller_epoch == slot.epoch
                    && matches!(&summary.result, CurrentCandidates::Sole { module: old, scan, .. } if old == &module && scan.generation() == observation.scan.generation());
                if !unchanged {
                    summary.epoch = summary.epoch.and_then(|epoch| epoch.checked_add(1));
                }
                summary.epoch.map_or(CurrentCandidates::Unknown, |epoch| {
                    CurrentCandidates::Sole {
                        module,
                        epoch: OwnershipEpoch(epoch),
                        scan: observation.scan.clone(),
                    }
                })
            } else {
                CurrentCandidates::Unknown
            };
            summary.finish(
                result,
                slot.epoch,
                slot.last_authority_failure,
                index.last_authority_failure,
                FinishLeg::Completed,
            );
            summary.candidate = None;
        }
    }
}
