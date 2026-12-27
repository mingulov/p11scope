//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

owned_state! {
    /// Per-key joint feeds and their tick and release queues.
    pub(crate) struct JointFeedState {
        /// Current Joint-mode feeds; feeds may permanently fall back.
        joint_feeds: usize,
        /// Capture-lifetime latch: some feed has been Joint. Independent
        /// of object publication authority, because an ordered fallback can
        /// leave opens behind before any seal arrives.
        accounting: bool,
        /// Births-phase tick work queue: feeds whose state a tick could
        /// change ([`needs_tick`]), in kindling order. Kindling
        /// transitions (staged push, cooldown arm, stuck pass, disposal)
        /// push through [`note_tick_dirty`]; each Births pass drains at
        /// most 64 entries, and a tick that proves boring drops the feed
        /// until the next kindling. `tick_queued` dedupes membership so
        /// a flood of kindlings cannot queue one feed twice. Replaces
        /// the per-pass registry tick scan.
        ///
        /// [`needs_tick`]: crate::semantics_key_use::JointStaging::needs_tick
        /// [`note_tick_dirty`]: CallerRegistry::note_tick_dirty
        tick_queue: std::collections::VecDeque<RegistryInstanceId>,
        tick_queued: std::collections::HashSet<RegistryInstanceId>,
        /// Feeds with pending ledger releases (dedupe set beside it):
        /// every mutation that can pend a release kindles its feed,
        /// and the release flush drains the queue instead of walking
        /// all feeds. Bounded by staged-plus-stride volume per pass.
        release_queue: std::collections::VecDeque<RegistryInstanceId>,
        release_queued: std::collections::HashSet<RegistryInstanceId>,
        /// Take-failure reseeds spent per image (task cookie, exec id):
        /// an unfenced take-failure fallback queues one reseed birth so
        /// the session recovers, but a persistently failing truth must
        /// not reseed forever. Fenced voids do not spend this budget
        /// (each void already required Joint progress to void).
        joint_take_reseed_spent: std::collections::BTreeMap<(u64, u64), u8>,
    }
}

impl JointFeedState {
    pub(crate) fn new() -> Self {
        Self {
            joint_feeds: 0,
            accounting: false,
            tick_queue: std::collections::VecDeque::new(),
            tick_queued: std::collections::HashSet::new(),
            release_queue: std::collections::VecDeque::new(),
            release_queued: std::collections::HashSet::new(),
            joint_take_reseed_spent: std::collections::BTreeMap::new(),
        }
    }

    /// The next feed that owes the shared ledger a release.
    pub(crate) fn next_release(&mut self) -> Option<RegistryInstanceId> {
        let id = self.release_queue.pop_front()?;
        self.release_queued.remove(&id);
        Some(id)
    }

    /// Feeds that deliver through the shared journal right now.
    pub(crate) fn open_feeds(&self) -> usize {
        self.joint_feeds
    }

    pub(crate) fn feed_opened(&mut self) {
        self.joint_feeds = self.joint_feeds.saturating_add(1);
        self.accounting = true;
    }

    /// Whether calls reduce into the shared key-use accounting: from the
    /// first Joint feed to the end of the capture.
    pub(crate) fn accounting(&self) -> bool {
        self.accounting
    }

    /// A feed fell back or left with its instance.
    pub(crate) fn feed_closed(&mut self) {
        self.joint_feeds = self.joint_feeds.saturating_sub(1);
    }
}

/// Feeds a Births pass ticks at most: the tick drain pops this many
/// queued entries, then resumes next pass (per-pass bound that
/// resumes, never a raised constant).
pub(crate) const TICK_DRAIN_PER_PASS: usize = 64;

/// Reseed-awaiting feeds a Births pass verifies at most: the reseed
/// drain pops this many queued entries, then resumes next pass.
pub(crate) const RESEED_DRAIN_PER_PASS: usize = 64;

impl CallerRegistry {
    /// Queue one feed for its Births-phase tick. Kindling
    /// transitions (staged push, cooldown arm, stuck pass, disposal)
    /// call this when they make [`needs_tick`] true; the dedupe set
    /// keeps one entry per feed however many kindlings fire.
    ///
    /// [`needs_tick`]: crate::semantics_key_use::JointStaging::needs_tick
    pub(crate) fn note_tick_dirty(&mut self, id: RegistryInstanceId) {
        if self.joint_feed.tick_queued.insert(id) {
            self.joint_feed.tick_queue.push_back(id);
        }
    }

    /// Kindle one feed's pending releases for the next flush (the
    /// dedupe set keeps one entry per feed however many mutations
    /// pend). Every registry path that can pend a release calls
    /// this; the flush differential proves none is missed.
    pub(crate) fn note_release_pending(&mut self, id: RegistryInstanceId) {
        if self.joint_feed.release_queued.insert(id) {
            self.joint_feed.release_queue.push_back(id);
        }
    }

    /// Refresh one feed's reseed-awaiting membership after a
    /// segment/staging transition or tick visit: arms-open feeds
    /// enter the reseed queue, arms-closed feeds rely on pop-verify
    /// to drop their stale entry (insert-only sync keeps one
    /// mutation owner; removal is always lazy at the pop).
    pub(crate) fn sync_reseed_membership(&mut self, id: RegistryInstanceId) {
        let awaiting = self
            .instance_state
            .semantics
            .get(&id)
            .is_some_and(|record| {
                record.feed.reseed_eligible() || record.feed.reseed_doomed_awaiting()
            });
        if awaiting && self.grants.reseed_queued.insert(id) {
            self.grants.reseed_queue.push_back(id);
        }
    }

    /// One hook for both Births work queues after a feed mutation:
    /// queue the tick iff the feed needs one, and refresh its
    /// reseed-awaiting membership. Callers name the feed they just
    /// changed; evaluation is O(1) per feed, never a scan.
    pub(crate) fn note_feed_changed(&mut self, id: RegistryInstanceId) {
        if self
            .instance_state
            .semantics
            .get(&id)
            .is_some_and(|record| record.feed.needs_tick())
        {
            self.note_tick_dirty(id);
        }
        self.sync_reseed_membership(id);
    }

    /// Tick one quantum off every queued feed's stuck-degrade
    /// cooldown, and lift the stuck bar of every queued feed whose
    /// cooldown is served while the session is healthy. The machine
    /// calls this every Births phase beside the reseed drain, after
    /// that phase's births were offered: the pass that serves a
    /// cooldown still refuses its births as stuck-barred, and the
    /// lifted feed re-offers on the next pass. Each pass pops at
    /// most [`TICK_DRAIN_PER_PASS`] queued feeds; a tick that still
    /// needs work re-queues to the back (fair round-robin — every
    /// entry reaches the front), a tick that proves boring drops
    /// the feed until the next kindling. Returns popped entries.
    pub(crate) fn tick_reseed_cooldowns(&mut self) -> usize {
        // A served cooldown in a healthy session lifts the stuck bar
        // (fresh proof of health; no void needed), so the reseed
        // drain right after this tick can offer the fresh birth.
        let healthy = self.reseed_session_healthy();
        // Snapshot the intake: re-queued feeds go to the back and
        // wait for the next pass — otherwise one dirty feed would
        // burn the whole 64-entry budget re-popping itself.
        let intake = self
            .joint_feed
            .tick_queue
            .len()
            .min(super::TICK_DRAIN_PER_PASS);
        let mut popped = 0usize;
        for _ in 0..intake {
            let Some(id) = self.joint_feed.tick_queue.pop_front() else {
                break;
            };
            #[cfg(test)]
            self.note_registry_visits(1);
            self.joint_feed.tick_queued.remove(&id);
            popped += 1;
            let needs = self
                .instance_state
                .semantics
                .get(&id)
                .is_some_and(|record| record.feed.needs_tick());
            if needs && let Some(record) = self.instance_state.semantics.get_mut(&id) {
                record.feed.tick_reseed_cooldown();
                record.feed.tick_backlog_stuck();
                record.feed.lift_settled_stuck_bar(healthy);
            }
            // r9 shape-B backstop: a head seals never consume while
            // every birth arm stands closed would hold the feed (and
            // the lane's installs) forever — expire one head per
            // visited feed per pass with a named gap, so each
            // birth-blocked feed drains independently (the drain
            // visits at most TICK_DRAIN_PER_PASS queued feeds, so
            // per-feed pacing adds no new pass work) and the
            // drained feed can reseed on the next fresh
            // birth. Heads flow, staging drains, or any arm opens,
            // and nothing fires: only a stuck head on a
            // birth-blocked feed expires.
            // Nested (no `continue`): the membership sync and
            // re-queue below must run for every popped feed, not
            // just expired ones.
            let stuck = self
                .instance_state
                .semantics
                .get(&id)
                .map(|record| record.feed.backlog_head_stuck())
                .unwrap_or(0);
            if stuck > crate::semantics_key_use::BACKLOG_HEAD_STUCK_TTL_PASSES
                && let Some(key) = self
                    .instance_state
                    .records
                    .get(&id)
                    .map(|record| record.key.clone())
            {
                let blocked = self.joint_upgrade_block(&key).is_some()
                    && !self.joint_reseed_eligible(&key)
                    && !self.joint_doomed_awaiting(&key);
                if blocked
                    && let Some((position, age)) = self
                        .instance_state
                        .semantics
                        .get_mut(&id)
                        .and_then(|record| record.feed.take_expired_backlog_head())
                {
                    self.note_release_pending(id);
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
            // The visit may have flipped reseed arms (a served
            // cooldown kindles eligibility; an expiry may drain
            // staging): refresh membership while the feed is at
            // hand, so the reseed drain needs no scan either.
            self.sync_reseed_membership(id);
            // Still interesting: back of the queue (fair
            // round-robin). Boring: dropped until the next
            // kindling transition re-queues it.
            if self
                .instance_state
                .semantics
                .get(&id)
                .is_some_and(|record| record.feed.needs_tick())
            {
                self.joint_feed.tick_queue.push_back(id);
                self.joint_feed.tick_queued.insert(id);
            }
        }
        // Test-only differential (never a debug-wide scan on the
        // Births path): the full-registry oracle below runs only
        // under cfg(test), like the find_by_image differential.
        #[cfg(test)]
        {
            debug_assert!(
                self.tick_coverage_holds(),
                "every needs_tick feed is tick-queued (missed kindling?)"
            );
        }
        popped
    }

    /// Differential oracle for the tick queue (tests only):
    /// every feed whose tick could change it must be queued. A
    /// missed kindling hook fails loudly here instead of stranding
    /// the feed's cooldown/bar/stuck work silently.
    #[cfg(test)]
    pub(super) fn tick_coverage_holds(&self) -> bool {
        self.instance_state.semantics.values().all(|record| {
            !record.feed.needs_tick() || self.joint_feed.tick_queued.contains(&record.id)
        })
    }

    /// Queued tick entries (tests only).
    #[cfg(test)]
    pub(crate) fn tick_queued_len_for_test(&self) -> usize {
        self.joint_feed.tick_queue.len()
    }

    /// Queued reseed-awaiting entries (tests only).
    #[cfg(test)]
    pub(crate) fn reseed_queued_len_for_test(&self) -> usize {
        self.grants.reseed_queue.len()
    }

    /// Differential oracle for the reseed queue (tests only):
    /// every arms-open feed must be queued. A missed
    /// transition hook fails loudly here instead of stranding the
    /// feed without its reseed offer.
    #[cfg(test)]
    pub(super) fn reseed_coverage_holds(&self) -> bool {
        self.instance_state.semantics.values().all(|record| {
            !(record.feed.reseed_eligible() || record.feed.reseed_doomed_awaiting())
                || self.grants.reseed_queued.contains(&record.id)
        })
    }

    /// Event-scoped reseed queue fill (NOT per-pass): the voided-collect
    /// path calls this once per void to re-arm live Joint feeds, and
    /// voids are events, not passes. The per-pass Births caller uses
    /// the reseed-queue drain instead
    /// ([`queue_reseed_for_awaiting_feeds`]). Do not call this from
    /// any per-pass path: the full scan here is bounded by the
    /// registry limit, which is exactly what the per-pass drains
    /// avoid.
    ///
    /// [`queue_reseed_for_awaiting_feeds`]: CallerRegistry::queue_reseed_for_awaiting_feeds
    pub(super) fn queue_reseed_where(
        &mut self,
        mut eligible: impl FnMut(&InstanceSemanticRecord) -> bool,
    ) -> usize {
        let mut queued = 0usize;
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.semantics.len());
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
            if self.joint_reseed_pending(&image) {
                continue;
            }
            if self.grants.joint_reseed_queue.len() >= crate::discovery::instances::MAX_PENDING {
                break;
            }
            self.push_joint_reseed(image);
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
        self.push_joint_reseed(image);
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
            .joint_feed
            .joint_take_reseed_spent
            .get(&spent_key)
            .copied()
            .unwrap_or(0);
        if spent >= MAX_TAKE_RESEEDS_PER_IMAGE
            || (spent == 0
                && self.joint_feed.joint_take_reseed_spent.len() >= self.instance_state.limit)
        {
            return false;
        }
        if self.grants.joint_reseed_queue.len() >= crate::discovery::instances::MAX_PENDING {
            return false;
        }
        self.joint_feed
            .joint_take_reseed_spent
            .insert(spent_key, spent + 1);
        self.push_joint_reseed(image);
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

    #[cfg(test)]
    pub(crate) fn joint_feed_targets(&self) -> impl Iterator<Item = JointFeedTarget> + '_ {
        // Lazy: bumps the full length at construction (an upper
        // bound when the caller stops early).
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.semantics.len());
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
        // Lazy: bumps the full length at construction (an upper
        // bound when the caller stops early).
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.semantics.len());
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
                    && !(self.grants.joint_grants.contains_key(&input.key)
                        && record.feed.upgrade_eligible()
                        && self.joint_upgrade_eligible(&input.key))
                    && !self.joint_reseed_will_accept(input, &record.feed)
            }),
            None => !self.grants.joint_grants.contains_key(&input.key),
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
        routers.iter().any(|router| {
            self.instance_state
                .key_by_image_router
                .get(&(image.task_cookie, image.exec_id, *router))
                .is_some_and(|bucket| !bucket.is_empty())
        })
    }

    /// One key's image-router index triple: the (image cookie,
    /// image exec, router) the re-offer eviction probes match
    /// without domain or module.
    pub(super) fn image_router_triple(
        key: &InstanceKey,
    ) -> (u64, u64, crate::discovery::instances::InstanceId) {
        (key.image.task_cookie, key.image.exec_id, key.router)
    }

    /// Record one applied key's triple (D3): the single owner of
    /// `key_by_image_router` inserts, called with `by_key`'s
    /// insert. Buckets hold every id (no dedup: each insert names
    /// a live row; overwrites remove the stale id first at the
    /// call site).
    pub(super) fn index_key_insert(&mut self, key: &InstanceKey, id: RegistryInstanceId) {
        self.instance_state
            .key_by_image_router
            .entry(Self::image_router_triple(key))
            .or_default()
            .push(id);
    }

    /// Forget one applied key's triple (D3): the single owner of
    /// `key_by_image_router` removes, called with `by_key`'s
    /// remove (and on insert-overwrite for the stale id). Empty
    /// buckets drop so emptiness stays meaningful.
    pub(super) fn index_key_remove(&mut self, key: &InstanceKey, id: RegistryInstanceId) {
        let triple = Self::image_router_triple(key);
        if let Some(bucket) = self.instance_state.key_by_image_router.get_mut(&triple) {
            bucket.retain(|kept| *kept != id);
            if bucket.is_empty() {
                self.instance_state.key_by_image_router.remove(&triple);
            }
        }
    }

    /// Count one pending grant's triple (D3): called with every
    /// `joint_grants` insert.
    pub(super) fn index_grant_insert(
        &mut self,
        triple: (u64, u64, crate::discovery::instances::InstanceId),
    ) {
        *self.grants.grant_by_image_router.entry(triple).or_default() += 1;
    }

    /// Uncount one pending grant's triple (D3): called with every
    /// `joint_grants` remove that actually removed. Zero counts
    /// drop so presence stays meaningful.
    pub(super) fn index_grant_remove(
        &mut self,
        triple: (u64, u64, crate::discovery::instances::InstanceId),
    ) {
        if let Some(count) = self.grants.grant_by_image_router.get_mut(&triple) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.grants.grant_by_image_router.remove(&triple);
            }
        }
    }

    /// Pending-grant triple count (tests only).
    #[cfg(test)]
    pub(crate) fn grant_triple_count_for_test(
        &self,
        cookie: u64,
        exec: u64,
        router: crate::discovery::instances::InstanceId,
    ) -> usize {
        self.grants
            .grant_by_image_router
            .get(&(cookie, exec, router))
            .copied()
            .unwrap_or(0)
    }

    /// Pending-grant keys from the base map (tests only): the
    /// scan oracle reads this, never the triple counts.
    #[cfg(test)]
    pub(crate) fn joint_grant_keys_for_test(&self) -> Vec<InstanceKey> {
        self.grants.joint_grants.keys().cloned().collect()
    }

    /// Origin-grant keys from the incremental set (tests only).
    #[cfg(test)]
    pub(crate) fn origin_grant_keys_for_test(&self) -> Vec<InstanceKey> {
        self.grants.origin_grant_keys.iter().cloned().collect()
    }

    /// The incremental origin set tracks the grant map exactly
    /// (tests only): every origin grant's key is present, and no
    /// other key is.
    #[cfg(test)]
    pub(crate) fn origin_grant_set_matches_for_test(&self) -> bool {
        let walked: std::collections::HashSet<InstanceKey> = self
            .grants
            .joint_grants
            .iter()
            .filter(|(_, grant)| grant.origin.is_some())
            .map(|(key, _)| key.clone())
            .collect();
        self.grants.origin_grant_keys == walked
    }

    /// Applied-key triple bucket size (tests only).
    #[cfg(test)]
    pub(crate) fn key_triple_len_for_test(
        &self,
        cookie: u64,
        exec: u64,
        router: crate::discovery::instances::InstanceId,
    ) -> usize {
        self.instance_state
            .key_by_image_router
            .get(&(cookie, exec, router))
            .map_or(0, |bucket| bucket.len())
    }

    /// Rebuild the grant triple counts from the map (D3): the
    /// validate-retain drops grants by predicate without naming
    /// them, so it rebuilds after. The retain itself scans per
    /// publish (event-scoped, not per-pass); the rebuild rides it.
    /// Test-only grant-index oracle: rebuild the triple counts
    /// from the map and report whether they match the maintained
    /// index. Validation maintains the index incrementally now
    /// (every insert/remove syncs), so production never rebuilds.
    #[cfg(test)]
    pub(super) fn grant_index_matches_rebuild_for_test(&self) -> bool {
        let mut rebuilt: HashMap<(u64, u64, crate::discovery::instances::InstanceId), usize> =
            HashMap::new();
        for key in self.grants.joint_grants.keys() {
            *rebuilt.entry(Self::image_router_triple(key)).or_default() += 1;
        }
        rebuilt == self.grants.grant_by_image_router
    }

    /// The applied-key triple index matches a rebuild from
    /// `by_key` (D3): buckets compare order-insensitively (both
    /// sides sort; insertion order never affects the gate, which
    /// only ever uses a single match).
    #[cfg(test)]
    pub(super) fn key_index_matches_rebuild_for_test(&self) -> bool {
        let mut rebuilt: HashMap<
            (u64, u64, crate::discovery::instances::InstanceId),
            Vec<RegistryInstanceId>,
        > = HashMap::new();
        for (key, id) in &self.instance_state.by_key {
            rebuilt
                .entry(Self::image_router_triple(key))
                .or_default()
                .push(*id);
        }
        if rebuilt.len() != self.instance_state.key_by_image_router.len() {
            return false;
        }
        rebuilt.iter().all(|(triple, ids)| {
            let Some(bucket) = self.instance_state.key_by_image_router.get(triple) else {
                return false;
            };
            let mut want = ids.clone();
            want.sort();
            let mut got = bucket.clone();
            got.sort();
            want == got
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
        // mid-flight there; evicting would orphan it. One probe
        // per router over the grant triple counts (D3).
        let blocked = routers.iter().any(|router| {
            self.grants
                .grant_by_image_router
                .get(&(image.task_cookie, image.exec_id, *router))
                .is_some_and(|count| *count > 0)
        });
        if blocked {
            return None;
        }
        // Displaced-row count: the atomic eviction retires every
        // matching row but viability proves one replacement, so
        // only a single-row observation may evict. One probe per
        // router over the key triple buckets (D3); buckets mirror
        // `by_key` exactly, so the count matches the scan.
        let mut matching = None;
        for router in routers {
            let Some(bucket) = self.instance_state.key_by_image_router.get(&(
                image.task_cookie,
                image.exec_id,
                *router,
            )) else {
                continue;
            };
            for id in bucket {
                if matching.is_some() {
                    return None;
                }
                matching = Some(*id);
            }
        }
        let id = matching?;
        // A record miss refuses eviction gracefully (never a
        // panic): the no-matching-row arm below covers it, and
        // `evict_unsafe_names_no_matching_row` pins the miss.
        let key = self.instance_state.records.get(&id)?.key.clone();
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
        // Triple-index probes (D3): a mid-flight grant shares
        // the image-router triple exactly, so one probe per router
        // replaces the grant-map sweep.
        if routers.iter().any(|router| {
            self.grants.grant_by_image_router.contains_key(&(
                image.task_cookie,
                image.exec_id,
                *router,
            ))
        }) {
            return Some("mid_flight_grant");
        }
        // Bucket walk over the applied-key triple index: each
        // consulted bucket holds only rows sharing the triple, and
        // the round-trip through by_key admits exactly the rows the
        // whole-map sweep would find. Only the single-match key is
        // ever used, so bucket order is immaterial. Like the safe
        // predicate, a second bucket row of any kind refuses at once
        // (`multi_row`): the walk examines at most two rows per
        // re-offer, inside the re-offer's own unit.
        let mut matching = None;
        let mut examined = 0usize;
        for router in routers {
            let Some(bucket) = self.instance_state.key_by_image_router.get(&(
                image.task_cookie,
                image.exec_id,
                *router,
            )) else {
                continue;
            };
            for id in bucket {
                #[cfg(test)]
                self.note_instance_visits(1);
                if examined > 0 {
                    return Some("multi_row");
                }
                examined += 1;
                let Some(key) = self
                    .instance_state
                    .records
                    .get(id)
                    .map(|record| &record.key)
                else {
                    continue;
                };
                if key.image.task_cookie != image.task_cookie
                    || key.image.exec_id != image.exec_id
                    || key.router != *router
                {
                    continue;
                }
                if self.instance_state.by_key.get(key) != Some(id) {
                    continue;
                }
                if matching.is_some() {
                    return Some("multi_row");
                }
                matching = Some(key.clone());
            }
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
}
