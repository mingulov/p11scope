//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

impl CallerRegistry {
    /// Tick one quantum off every feed's stuck-degrade cooldown, and
    /// lift the stuck bar of every feed whose cooldown is served while
    /// the session is healthy. The machine calls this every Births
    /// phase beside the reseed queue scan, after that phase's births
    /// were offered: the pass that serves a cooldown still refuses its
    /// births as stuck-barred, and the lifted feed re-offers on the
    /// next pass. The scan itself is bounded by the registry limit.
    pub(crate) fn tick_reseed_cooldowns(&mut self) {
        // A served cooldown in a healthy session lifts the stuck bar
        // (fresh proof of health; no void needed), so the reseed queue
        // scan right after this tick can offer the fresh birth.
        let healthy = self.reseed_session_healthy();
        // Ids first: the backstop below interleaves feed mutation
        // with registry-immutable guard probes and gap rows.
        let ids: Vec<RegistryInstanceId> = self.instance_state.semantics.keys().copied().collect();
        for id in ids {
            if let Some(record) = self.instance_state.semantics.get_mut(&id) {
                record.feed.tick_reseed_cooldown();
                record.feed.tick_backlog_stuck();
                record.feed.lift_settled_stuck_bar(healthy);
            }
            // r9 shape-B backstop: a head seals never consume while
            // every birth arm stands closed would hold the feed (and
            // the lane's installs) forever — expire one head per pass
            // with a named gap, so the window closes counted and the
            // drained feed can reseed on the next fresh birth. Heads
            // flow, staging drains, or any arm opens, and nothing
            // fires: only a stuck head on a birth-blocked feed
            // expires.
            let stuck = self
                .instance_state
                .semantics
                .get(&id)
                .map(|record| record.feed.backlog_head_stuck())
                .unwrap_or(0);
            if stuck <= crate::semantics_key_use::BACKLOG_HEAD_STUCK_TTL_PASSES {
                continue;
            }
            let Some(key) = self
                .instance_state
                .records
                .get(&id)
                .map(|record| record.key.clone())
            else {
                continue;
            };
            if self.joint_upgrade_block(&key).is_none()
                || self.joint_reseed_eligible(&key)
                || self.joint_doomed_awaiting(&key)
            {
                continue;
            }
            let Some((position, age)) = self
                .instance_state
                .semantics
                .get_mut(&id)
                .and_then(|record| record.feed.take_expired_backlog_head())
            else {
                continue;
            };
            let caller = self
                .instance_state
                .records
                .get(&id)
                .map(|record| record.caller);
            self.record_gap(RegistryGap {
                caller,
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                reason: format!(
                    "joint_backlog_head_expired ttl={} age={age} pos={position}",
                    crate::semantics_key_use::BACKLOG_HEAD_STUCK_TTL_PASSES
                ),
                budget: None,
                units: None,
            });
        }
    }

    pub(super) fn queue_reseed_where(
        &mut self,
        mut eligible: impl FnMut(&InstanceSemanticRecord) -> bool,
    ) -> usize {
        let mut queued = 0usize;
        let ids: Vec<RegistryInstanceId> = self
            .instance_state
            .semantics
            .iter()
            .filter(|(_, record)| eligible(record))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let Some(record) = self.instance_state.records.get(&id) else {
                continue;
            };
            let image = record.key.image;
            if self.joint_reseed_queue.contains(&image) {
                continue;
            }
            if self.joint_reseed_queue.len() >= crate::discovery::instances::MAX_PENDING {
                break;
            }
            self.joint_reseed_queue.push(image);
            queued += 1;
        }
        queued
    }

    /// Queue one reseed image (a fenced void ending the test arranges
    /// separately, or not at all): the machine twin drives the drain
    /// without a full void.
    #[cfg(test)]
    pub(crate) fn queue_joint_reseed_for_test(
        &mut self,
        image: p11scope_ebpf_common::ImageIdentity,
    ) {
        self.joint_reseed_queue.push(image);
    }

    /// Queue one take-failure reseed for an image whose Joint feed a
    /// take failure just ended without a fence: the birth is dead
    /// (`BootstrapMismatch` never resumes), so only a fresh birth
    /// can attribute again. The feed must still be reseed-eligible
    /// and the image must hold unspent budget; a queued reseed
    /// spends one. Fenced endings use the void arm instead (each
    /// void already required Joint progress). Returns whether an
    /// entry was queued.
    pub(crate) fn maybe_queue_take_reseed(
        &mut self,
        key: &InstanceKey,
        image: ImageIdentity,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
        fenced: bool,
    ) -> bool {
        /// Take-failure reseeds per image before the fallback stays
        /// terminal. Small: one recovers (a fresh birth at current
        /// truth), and two more absorb races where churn overlaps
        /// the fresh birth's own take.
        const MAX_TAKE_RESEEDS_PER_IMAGE: u8 = 3;
        if take_failed.is_none() || fenced || !self.joint_reseed_eligible(key) {
            return false;
        }
        let spent_key = (image.task_cookie, image.exec_id);
        let spent = self
            .joint_take_reseed_spent
            .get(&spent_key)
            .copied()
            .unwrap_or(0);
        if spent >= MAX_TAKE_RESEEDS_PER_IMAGE
            || (spent == 0 && self.joint_take_reseed_spent.len() >= self.instance_state.limit)
        {
            return false;
        }
        if self.joint_reseed_queue.len() >= crate::discovery::instances::MAX_PENDING {
            return false;
        }
        self.joint_take_reseed_spent.insert(spent_key, spent + 1);
        self.joint_reseed_queue.push(image);
        true
    }

    /// Latch the lane's journal linkage from its drain producers. The
    /// Joint birth path calls this every quantum; tests latch the world
    /// they model. Only a linked lane installs Joint feeds.
    pub(crate) fn note_journal_linked(&mut self, linked: bool) {
        self.instance_state.journal_linked = linked;
    }

    /// Whether a journal producer is linked for this lane.
    pub(crate) fn journal_linked(&self) -> bool {
        self.instance_state.journal_linked
    }

    /// Disclose the unlinked journal once per lane: the first call
    /// records the `joint_journal_unavailable` gap; later calls change
    /// nothing, however many births arrive.
    pub(crate) fn disclose_joint_journal_unavailable_once(&mut self) {
        if self.instance_state.journal_unavailable_disclosed {
            return;
        }
        self.instance_state.journal_unavailable_disclosed = true;
        self.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "per-key tracking is off; this capture keeps S1 mechanisms and API results"
                .into(),
            reason: "joint_journal_unavailable".into(),
            budget: None,
            units: None,
        });
    }

    /// Grants the unlinked backstop routed to S1Only. Exact even though
    /// the lane discloses once.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn joint_backstop_routed(&self) -> u64 {
        self.instance_state.joint_backstop_routed
    }

    /// Calls refused for this caller before application for an unproven
    /// or unbound instance: the fourth q2 conservation term (R-59).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn instance_calls_refused(&self, caller: CallerId) -> u64 {
        self.instance_state
            .instance_calls_refused
            .get(&caller)
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn joint_feed_targets(&self) -> impl Iterator<Item = JointFeedTarget> + '_ {
        self.instance_state.semantics.values().filter_map(|record| {
            if record.feed.mode() != FeedMode::Joint {
                return None;
            }
            Some(JointFeedTarget {
                id: record.id,
                caller: record.caller,
                bootstrap: *record.feed.selected_receipt()?,
            })
        })
    }

    /// One real selected incarnation, including its negative-only history
    /// after fallback. Never-selected, retired or superseded S1Only records
    /// do not gain a receipt or positive replay permission here.
    pub(super) fn joint_history_target(
        &self,
        record: &InstanceSemanticRecord,
    ) -> Option<(JointFeedTarget, FeedMode)> {
        let bootstrap = *record.feed.selected_receipt()?;
        let mode = record.feed.mode();
        if mode == FeedMode::S1Only {
            let current = self.instance_state.records.get(&record.id)?;
            if current.state == InstanceLifecycle::Retired
                || current.caller != record.caller
                || self.instance_state.by_key.get(&current.key) != Some(&record.id)
            {
                return None;
            }
        }
        Some((
            JointFeedTarget {
                id: record.id,
                caller: record.caller,
                bootstrap,
            },
            mode,
        ))
    }

    pub(crate) fn joint_history_targets(
        &self,
    ) -> impl Iterator<Item = (JointFeedTarget, FeedMode)> + '_ {
        self.instance_state
            .semantics
            .values()
            .filter_map(|record| self.joint_history_target(record))
    }

    pub(crate) fn joint_history_mode(&self, target: &JointFeedTarget) -> Option<FeedMode> {
        let (current, mode) =
            self.joint_history_target(self.instance_state.semantics.get(&target.id)?)?;
        (current.caller == target.caller && current.bootstrap == target.bootstrap).then_some(mode)
    }

    /// Read-only selection for this exact admitted instance, including an
    /// as-yet unregistered S1Only sibling. An installed original grant still
    /// selects Joint; no numeric caller/image comparison installs a feed.
    pub(crate) fn admitted_feed_is_s1only(&self, input: &AdmittedInstanceCall) -> bool {
        match self.instance_state.by_key.get(&input.key) {
            // An untouched S1Only registration holding this pass's
            // validated grant selects Joint at the drain, exactly as an
            // unregistered key with a grant: its first original is not
            // an S1Only subject (disposing it would refuse the journal
            // key the new feed is about to seal).
            // Likewise a voided feed whose pending grant this pass's
            // reseed will accept: its originals belong to the reseeded
            // segment, and disposing them as S1-only subjects would
            // refuse the very key the reseed seals (seen live: every
            // post-void reseed died DomainTainted on its own traffic).
            Some(id) => self.instance_state.semantics.get(id).is_none_or(|record| {
                record.caller == input.caller
                    && record.feed.mode() == FeedMode::S1Only
                    && !(self.joint_grants.contains_key(&input.key)
                        && record.feed.upgrade_eligible()
                        && self.joint_upgrade_eligible(&input.key))
                    && !self.joint_reseed_will_accept(input, &record.feed)
            }),
            None => !self.joint_grants.contains_key(&input.key),
        }
    }

    /// Whether this exact admitted key already holds an installed
    /// feed that is not S1Only: a birth offer for it is a healthy
    /// duplicate the per-key path would leave final
    /// (`AlreadySelected`), never defer. The batch-wide deferral
    /// path skips such keys instead of re-offering — and evicting
    /// — a feed that never failed. Held S1Only keys and unheld
    /// keys still re-offer, exactly as the per-key probe decides.
    pub(crate) fn held_feed_is_not_s1only(&self, input: &AdmittedInstanceCall) -> bool {
        self.instance_state.by_key.contains_key(&input.key) && !self.admitted_feed_is_s1only(input)
    }

    /// Whether this exact admitted key is a healthy duplicate: it
    /// holds an installed non-S1Only feed (counting this pass's
    /// validated grant, which reads Joint-selected) and can no
    /// longer upgrade. The per-key install path and the batch-wide
    /// deferral path share this probe, so an upgrade-eligible S1Only
    /// birth is never a final duplicate in one path but not the
    /// other.
    pub(crate) fn held_feed_is_healthy_duplicate(&self, input: &AdmittedInstanceCall) -> bool {
        self.held_feed_is_not_s1only(input) && !self.joint_upgrade_eligible(&input.key)
    }

    /// Whether any applied registry key is registered for one of these
    /// router instances of an image. A re-offer eviction for such an
    /// image would orphan its feed (the reseedable segment, receipt
    /// and cooldown), so the machine declines to evict for an
    /// untouched or receipted registered key, which waits on its own
    /// re-arm retries instead; a birth-stranded row evicts (see
    /// [`Self::joint_image_router_birth_stranded`]). Only applied
    /// records count: staged-but-unapplied rows hold no feed yet.
    /// Matches image plus router exactly; domain and module are
    /// ignored (a superset, fail safe: over-protection only delays
    /// a futile eviction).
    pub(crate) fn joint_image_router_registered(
        &self,
        image: p11scope_ebpf_common::ImageIdentity,
        routers: &[crate::discovery::instances::InstanceId],
    ) -> bool {
        self.instance_state.by_key.keys().any(|key| {
            key.image.task_cookie == image.task_cookie
                && key.image.exec_id == image.exec_id
                && routers.contains(&key.router)
        })
    }

    /// Whether the one applied registry key holding these
    /// observed instances is birth-stranded: S1Only with no
    /// selected receipt and no upgrade path, so neither a later
    /// birth nor any re-arm retry can ever flip it Joint, and
    /// evicting the observation orphans no Joint segment. A row
    /// still upgrade-eligible (untouched: it may select Joint on
    /// a later birth's valid grant), holding a receipt (re-arm
    /// retries can resume/reseed it), or authority-exhausted
    /// protects the observation, as does a staged unapplied grant
    /// for a matching key (a birth mid-flight there). The
    /// surviving row must also pass the shared registration
    /// lattice for a hypothetical fresh key (same caller,
    /// provider module and domain/image scope): evicting when the
    /// replacement registration would refuse destroys live S1
    /// attribution for no recovery. The eviction is atomic over
    /// the whole observation while viability proves only one
    /// replacement, so an observation holding any other row count
    /// never evicts: zero rows have nothing stranded, and two or
    /// more rows keep the observation (a missing key size there
    /// stays a disclosed gap). Fail closed: any refusal — or an
    /// inconsistent row — keeps the observation.
    /// Structural eviction safety for one observed image plus its
    /// routers, shared by birth-stranded rows and decline-capped
    /// rows: no mid-flight grant, exactly one matching applied row,
    /// and lattice viability for the fresh replacement. Row-state
    /// protections (receipt, exhaustion, upgrade eligibility) stay
    /// with the stranded predicate: a decline-capped row evicts
    /// despite them, bounded by the decline cap. Returns the single
    /// matching key when safe.
    pub(crate) fn joint_image_router_evict_safe(
        &self,
        image: p11scope_ebpf_common::ImageIdentity,
        routers: &[crate::discovery::instances::InstanceId],
    ) -> Option<InstanceKey> {
        // A staged unapplied grant for a matching key is a birth
        // mid-flight there; evicting would orphan it.
        if self.joint_grants.keys().any(|key| {
            key.image.task_cookie == image.task_cookie
                && key.image.exec_id == image.exec_id
                && routers.contains(&key.router)
        }) {
            return None;
        }
        // Displaced-row count: the atomic eviction retires every
        // matching row but viability proves one replacement, so
        // only a single-row observation may evict.
        let mut matching = None;
        for key in self.instance_state.by_key.keys() {
            if key.image.task_cookie != image.task_cookie
                || key.image.exec_id != image.exec_id
                || !routers.contains(&key.router)
            {
                continue;
            }
            if matching.is_some() {
                return None;
            }
            matching = Some(key.clone());
        }
        let key = matching?;
        let record = self.instance_state.by_key.get(&key).and_then(|id| {
            self.instance_state.semantics.get(id)?;
            self.instance_state.records.get(id)
        })?;
        // Shared drain lattice for the hypothetical fresh key:
        // evict only if its registration would be accepted.
        if !matches!(
            self.registration_decision(
                RegistrationKey::Fresh {
                    domain: key.domain,
                    image: key.image,
                },
                &key.module,
                record.caller,
                None,
                None,
            ),
            RegistrationOutcome::Accept { .. }
        ) {
            return None;
        }
        Some(key)
    }

    /// Mirror of [`Self::joint_image_router_evict_safe`]: the
    /// first gate that fails, same gates in the same order
    /// (`None` exactly when eviction is safe). Change both
    /// together. Diagnostics only, never authority.
    pub(crate) fn joint_image_router_evict_unsafe_reason(
        &self,
        image: p11scope_ebpf_common::ImageIdentity,
        routers: &[crate::discovery::instances::InstanceId],
    ) -> Option<&'static str> {
        if self.joint_grants.keys().any(|key| {
            key.image.task_cookie == image.task_cookie
                && key.image.exec_id == image.exec_id
                && routers.contains(&key.router)
        }) {
            return Some("mid_flight_grant");
        }
        let mut matching = None;
        for key in self.instance_state.by_key.keys() {
            if key.image.task_cookie != image.task_cookie
                || key.image.exec_id != image.exec_id
                || !routers.contains(&key.router)
            {
                continue;
            }
            if matching.is_some() {
                return Some("multi_row");
            }
            matching = Some(key.clone());
        }
        let Some(key) = matching else {
            return Some("no_matching_row");
        };
        let Some(record) = self.instance_state.by_key.get(&key).and_then(|id| {
            self.instance_state.semantics.get(id)?;
            self.instance_state.records.get(id)
        }) else {
            return Some("no_matching_row");
        };
        if !matches!(
            self.registration_decision(
                RegistrationKey::Fresh {
                    domain: key.domain,
                    image: key.image,
                },
                &key.module,
                record.caller,
                None,
                None,
            ),
            RegistrationOutcome::Accept { .. }
        ) {
            return Some("fresh_viability_refused");
        }
        None
    }

    /// Record one no-evict reason if never rowed (distinct-value
    /// bound; diagnostics only, never authority). Returns whether
    /// the caller should row it.
    pub(crate) fn note_evict_unsafe_once(&mut self, reason: &str) -> bool {
        self.instance_state
            .evict_unsafe_rowed
            .insert(reason.to_string())
    }

    pub(crate) fn joint_image_router_birth_stranded(
        &self,
        image: p11scope_ebpf_common::ImageIdentity,
        routers: &[crate::discovery::instances::InstanceId],
    ) -> bool {
        let Some(key) = self.joint_image_router_evict_safe(image, routers) else {
            return false;
        };
        let Some(semantics) = self
            .instance_state
            .by_key
            .get(&key)
            .and_then(|id| self.instance_state.semantics.get(id))
        else {
            return false;
        };
        // Row-state protections (not drain refusals): a receipt
        // selects Joint already, exhaustion names a hopeless
        // row, and an upgrade-eligible row may still birth.
        semantics.feed.selected_receipt().is_none()
            && !semantics.authority_exhausted
            && !self.joint_upgrade_eligible(&key)
    }

    /// Whether the drain would refuse a reseed onto this key's feed
    /// as segment-unresumable for a birth carrying this proof (see
    /// the feed predicate). Unregistered keys have no feed to doom.
    pub(crate) fn joint_reselect_segment_doomed(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.instance_state
            .by_key
            .get(&input.key)
            .and_then(|id| self.instance_state.semantics.get(id))
            .is_some_and(|record| record.feed.reselect_segment_doomed(new_proof))
    }

    /// Whether the reseed arm would refuse a birth carrying this proof
    /// as stuck-barred (see the feed predicate). Unregistered keys
    /// have no feed to bar.
    pub(crate) fn joint_reselect_stuck_barred(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.instance_state
            .by_key
            .get(&input.key)
            .and_then(|id| self.instance_state.semantics.get(id))
            .is_some_and(|record| record.feed.reseed_stuck_barred(new_proof))
    }

    /// Whether a reseed onto this key's feed would wait out the
    /// unhealthy window: the feed is reseed-eligible but the session
    /// has not published a full health window since its last
    /// stuck-session abandon. Unregistered keys have no feed to gate.
    pub(crate) fn joint_reselect_unhealthy(&self, input: &AdmittedInstanceCall) -> bool {
        self.instance_state
            .by_key
            .get(&input.key)
            .and_then(|id| self.instance_state.semantics.get(id))
            .is_some_and(|record| record.feed.reseed_eligible() && !self.reseed_session_healthy())
    }
}
