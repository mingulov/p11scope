//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

owned_state! {
    /// Images whose caller could not be identified.
    pub(crate) struct UnidentifiedImages {
        /// Module-level witness gaps already recorded, once per (module,
        /// subject); bounded like `coverage_gap_memo`.
        witness_gap_memo: BTreeSet<(ModuleKey, &'static str)>,
        /// Bounds for unidentified caller-image sets (slice 1, LIM-1).
        /// `pub(crate)` so tests shrink them; production keeps defaults.
        unbound_image_limits: UnboundImageLimits,
        /// Run-wide distinct unidentified caller images (slice 1): the
        /// union of committed single-module inserts, each with its
        /// historical host pid (Part C). Cookies never publish: only
        /// the count, the saturation flag, and the host-pid list reach
        /// output. Every publish folds images past
        /// [`UNBOUND_RETAINED_MAX`] (oldest first) into the exact
        /// per-exe aggregates below, so this stays bounded while totals
        /// stay exact.
        unidentified_images: HashMap<DomainCookie, UnboundPid>,
        /// The run-wide image set hit its bound: the published count is a
        /// lower bound. Sticky.
        unidentified_images_saturated: bool,
        /// Distinct images (with their host pids) the run-wide bound
        /// turned away, saturating. Sticky.
        unidentified_pids_dropped: u64,
        /// Folded run-wide images past the retention bound: exact
        /// per-(domain, exe) aggregates. Bounded by
        /// [`UNBOUND_FOLD_GROUPS_MAX`]; past it further groups fold into
        /// the counted overflow below.
        unidentified_folded: HashMap<UnboundFoldKey, UnboundExeGroup>,
        /// Folded images whose exe group found no bucket past the group
        /// bound: counted, never named.
        unidentified_fold_overflow_images: u64,
        /// Their folded `calls_at_least` sum: counted with the images.
        unidentified_fold_overflow_calls: u64,
        /// Exact folded image total (buckets plus overflow): with the
        /// retained map length this sums the published total in O(1).
        /// Monotonic: folds never leave the aggregate.
        unidentified_folded_total: u64,
        /// Recently-folded run-wide cookies with the fold key each image
        /// folded under (its bucket, or the overflowed group when no
        /// bucket fit): the bounded re-witness index. Disjoint from the
        /// retained map (folding removes from retained before recording
        /// here, and a ring cookie never re-inserts as new). Bounded by
        /// [`UNBOUND_FOLD_RING_MAX`], FIFO-evicted via the order queue.
        unidentified_fold_ring: HashMap<DomainCookie, UnboundFoldKey>,
        /// Fold order of the ring above, oldest first: eviction order.
        unidentified_fold_ring_order: VecDeque<DomainCookie>,
    }
}

impl UnidentifiedImages {
    pub(crate) fn new() -> Self {
        Self {
            witness_gap_memo: BTreeSet::new(),
            unbound_image_limits: UnboundImageLimits::default(),
            unidentified_images: HashMap::new(),
            unidentified_images_saturated: false,
            unidentified_pids_dropped: 0,
            unidentified_folded: HashMap::new(),
            unidentified_fold_overflow_images: 0,
            unidentified_fold_overflow_calls: 0,
            unidentified_folded_total: 0,
            unidentified_fold_ring: HashMap::new(),
            unidentified_fold_ring_order: VecDeque::new(),
        }
    }

    pub(crate) fn limits(&self) -> UnboundImageLimits {
        self.unbound_image_limits
    }

    /// What the retained, folded and recently folded images hold in
    /// memory: how many rows each.
    pub(crate) fn retained_rows(&self) -> [usize; 3] {
        [
            self.unidentified_images.len(),
            self.unidentified_folded.len(),
            self.unidentified_fold_ring.len(),
        ]
    }
}

impl CallerRegistry {
    /// Insert `image` into a slice-1 image set: a known image keeps
    /// the earliest call, accumulates its folded calls, and keeps
    /// its first executable (resolve-once: only the EXEC backfill
    /// and the loss flip update it); a new image past the bound
    /// saturates and counts as dropped instead of growing.
    pub(super) fn insert_unbound_image(
        images: &mut HashMap<DomainCookie, UnboundPid>,
        saturated: &mut bool,
        dropped: &mut u64,
        limit: usize,
        image: UnboundImage,
    ) {
        if let Some(known) = images.get_mut(&image.cookie) {
            known.first_call_ns = known.first_call_ns.min(image.first_call_ns);
            known.calls_at_least = known.calls_at_least.saturating_add(image.calls);
        } else if images.len() < limit {
            images.insert(
                image.cookie,
                UnboundPid {
                    pid_host: image.pid_host,
                    first_call_ns: image.first_call_ns,
                    calls_at_least: image.calls,
                    exe: image.exe,
                },
            );
        } else {
            *saturated = true;
            *dropped = dropped.saturating_add(1);
        }
    }

    /// Fold run-wide images past the retention bound into exact
    /// per-exe aggregates: the newest [`UNBOUND_RETAINED_MAX`] by
    /// (`first_call_ns`, `pid_host`) stay per-cookie; older images
    /// fold oldest-first. Totals stay exact; only per-image naming
    /// past the bound is lost, and the aggregates say so.
    pub(super) fn fold_unbound_retention(&mut self) {
        if self.unidentified.unidentified_images.len() <= UNBOUND_RETAINED_MAX {
            return;
        }
        #[cfg(test)]
        self.note_registry_visits(self.unidentified.unidentified_images.len());
        let mut order: Vec<(DomainCookie, u64, u32)> = self
            .unidentified
            .unidentified_images
            .iter()
            .map(|(cookie, pid)| (*cookie, pid.first_call_ns, pid.pid_host))
            .collect();
        order.sort_by_key(|a| (a.1, a.2));
        let victims = order.len() - UNBOUND_RETAINED_MAX;
        for (cookie, _, _) in order.into_iter().take(victims) {
            let Some(pid) = self.unidentified.unidentified_images.remove(&cookie) else {
                continue;
            };
            self.fold_unbound_image(cookie, pid);
        }
    }

    /// Fold one run-wide image out of the retained set into its
    /// (domain, exe) bucket, or into the counted overflow past the
    /// group bound. The published total grows by exactly one either
    /// way, and the cookie joins the bounded re-witness ring either
    /// way (an overflowed cookie's refresh lands back in the
    /// counted overflow).
    pub(super) fn fold_unbound_image(&mut self, cookie: DomainCookie, pid: UnboundPid) {
        let key = UnboundFoldKey {
            domain: cookie.domain(),
            group: UnboundExeGroupKey::of(&pid.exe),
        };
        self.unidentified.unidentified_folded_total = self
            .unidentified
            .unidentified_folded_total
            .saturating_add(1);
        if let Some(bucket) = self.unidentified.unidentified_folded.get_mut(&key) {
            bucket.absorb(&pid);
        } else if self.unidentified.unidentified_folded.len() >= UNBOUND_FOLD_GROUPS_MAX {
            self.unidentified.unidentified_fold_overflow_images = self
                .unidentified
                .unidentified_fold_overflow_images
                .saturating_add(1);
            self.unidentified.unidentified_fold_overflow_calls = self
                .unidentified
                .unidentified_fold_overflow_calls
                .saturating_add(pid.calls_at_least);
        } else {
            let mut bucket = UnboundExeGroup::empty(key.group.clone(), pid.exe.clone());
            bucket.absorb(&pid);
            self.unidentified
                .unidentified_folded
                .insert(key.clone(), bucket);
        }
        self.remember_folded_cookie(cookie, key);
    }

    /// Remember one folded cookie with its fold key, FIFO-evicting
    /// past [`UNBOUND_FOLD_RING_MAX`]: the bounded re-witness index.
    /// Each cookie folds once (a ring cookie never re-inserts as
    /// new), so the order queue holds no duplicates.
    pub(super) fn remember_folded_cookie(&mut self, cookie: DomainCookie, key: UnboundFoldKey) {
        self.unidentified.unidentified_fold_ring.insert(cookie, key);
        self.unidentified
            .unidentified_fold_ring_order
            .push_back(cookie);
        while self.unidentified.unidentified_fold_ring.len() > UNBOUND_FOLD_RING_MAX {
            let Some(oldest) = self.unidentified.unidentified_fold_ring_order.pop_front() else {
                break;
            };
            self.unidentified.unidentified_fold_ring.remove(&oldest);
        }
        debug_assert!(
            self.unidentified.unidentified_fold_ring.len() <= UNBOUND_FOLD_RING_MAX,
            "the folded-cookie ring keeps its bound"
        );
    }

    /// Whether a late EXEC for `cookie` is worth resolving: the
    /// cookie is retained, or folded inside the re-witness ring
    /// (whose per-module images still resolve even though the
    /// run-wide aggregate keeps the honest unknown). Stray EXECs
    /// for unknown cookies still skip with no `/proc` cost, and a
    /// folded cookie past the ring window keeps the provisional
    /// verdict everywhere. The run-wide ring (thousands of images)
    /// covers the usual EXEC delay of a pass or two.
    pub(crate) fn unbound_backfill_admits(&self, cookie: DomainCookie) -> bool {
        self.unidentified.unidentified_images.contains_key(&cookie)
            || self
                .unidentified
                .unidentified_fold_ring
                .contains_key(&cookie)
    }

    /// Test-only: folded cookies remembered in the re-witness ring.
    #[cfg(test)]
    pub(crate) fn fold_ring_len_for_test(&self) -> usize {
        self.unidentified.unidentified_fold_ring.len()
    }

    /// Backfill one joined executable into every image set holding
    /// `cookie` (the EXEC arrived after the row staged). Unknown
    /// cookies attach nowhere and refuse nothing. An image that called
    /// before the exec at `exec_ns` ran another program then, and keeps
    /// what it has.
    pub(crate) fn attach_unbound_exe(
        &mut self,
        cookie: DomainCookie,
        exec_ns: u64,
        exe: UnboundExe,
    ) {
        if let Some(known) = self.unidentified.unidentified_images.get_mut(&cookie)
            && exec_ns <= known.first_call_ns
        {
            known.exe = exe.clone();
        }
        #[cfg(test)]
        self.note_registry_visits(self.records.module_count());
        for module in self.records.modules_mut() {
            if let Some(unbound) = module.unbound_use.as_mut()
                && let Some(known) = unbound.images.get_mut(&cookie)
                && exec_ns <= known.first_call_ns
            {
                known.exe = exe.clone();
            }
        }
    }

    /// Lifecycle evidence was lost in `domain`: every image of that
    /// domain still without a joined EXEC reads `exec_record_lost`.
    /// Images with a joined pair (resolved or unavailable) are
    /// unaffected: their EXEC provably arrived. Folded images flip by
    /// bucket: the domain's still-unjoined buckets move to the lost
    /// group with exact totals.
    pub(crate) fn flip_unbound_exec_loss(&mut self, domain: NativeDomainId) {
        let lost = UnboundExe {
            id: scopekit_identity::KernelExeId::from_record(0, 0),
            path: None,
            resolution: ExeResolution::ExecRecordLost,
            identity_candidates: Vec::new(),
        };
        #[cfg(test)]
        self.note_registry_visits(self.unidentified.unidentified_images.len());
        for (cookie, known) in self.unidentified.unidentified_images.iter_mut() {
            if cookie.domain() == domain && known.exe.resolution == ExeResolution::NoExecRecord {
                known.exe = lost.clone();
            }
        }
        #[cfg(test)]
        self.note_registry_visits(self.unidentified.unidentified_folded.len());
        let moving: Vec<UnboundFoldKey> = self
            .unidentified
            .unidentified_folded
            .keys()
            .filter(|key| {
                key.domain == domain
                    && matches!(
                        key.group,
                        UnboundExeGroupKey::Unknown(ExeResolution::NoExecRecord, _)
                    )
            })
            .cloned()
            .collect();
        for key in moving {
            let Some(bucket) = self.unidentified.unidentified_folded.remove(&key) else {
                continue;
            };
            let target = UnboundFoldKey {
                domain,
                group: UnboundExeGroupKey::Unknown(ExeResolution::ExecRecordLost, lost.id),
            };
            if let Some(lost_bucket) = self.unidentified.unidentified_folded.get_mut(&target) {
                lost_bucket.merge(&bucket);
            } else {
                let mut merged = UnboundExeGroup::empty(target.group.clone(), lost.clone());
                merged.merge(&bucket);
                self.unidentified
                    .unidentified_folded
                    .insert(target.clone(), merged);
            }
            // The re-witness ring follows the flip: a refresh of a
            // flipped cookie accumulates into the lost bucket, never
            // a resurrected provisional one.
            #[cfg(test)]
            self.note_registry_visits(self.unidentified.unidentified_fold_ring.len());
            for ring_key in self.unidentified.unidentified_fold_ring.values_mut() {
                if *ring_key == key {
                    *ring_key = target.clone();
                }
            }
        }
        #[cfg(test)]
        self.note_registry_visits(self.records.module_count());
        for module in self.records.modules_mut() {
            let Some(unbound) = module.unbound_use.as_mut() else {
                continue;
            };
            for (cookie, known) in unbound.images.iter_mut() {
                if cookie.domain() == domain && known.exe.resolution == ExeResolution::NoExecRecord
                {
                    known.exe = lost.clone();
                }
            }
        }
    }

    /// One module-level witness gap, once per (module, subject).
    pub(super) fn push_witness_gap(
        &mut self,
        key: &ModuleKey,
        module: Option<ModuleId>,
        subject: &'static str,
        reason: String,
    ) {
        let memo = (key.clone(), subject);
        if self.unidentified.witness_gap_memo.contains(&memo) {
            return;
        }
        if self.unidentified.witness_gap_memo.len() < self.records.limits().max_gaps {
            self.unidentified.witness_gap_memo.insert(memo);
        }
        self.push_gap(RegistryGap {
            caller: None,
            module,
            pid: None,
            subject: subject.into(),
            reason: with_key(reason, module, key),
            budget: None,
            units: None,
        });
    }

    /// Puts one reading of one counter on its edge: the calls after `base`,
    /// or all of them when that is 0. The counters of several files add up.
    /// What the edge has of the same counter already adds nothing (a stale
    /// refresh, a repeated first sight) and is no activity, so the last sight
    /// always names a read that brought calls. Retired callers are not frozen
    /// out: like a witness, the count is pre-exit history arriving late.
    /// Coverage notes never invent edges (one memoized gap).
    pub(super) fn apply_counted_use(
        &mut self,
        counter: Option<CounterKey>,
        (caller, module): (CallerId, &ModuleKey),
        (base, count): (u64, u64),
        (first_ns, last_ns): (u64, u64),
    ) {
        let id = self.records.module_id(module);
        if let Some(id) = id {
            self.coverage.pair_changed(caller, id);
            if let Some(edge) = self.records.edge(caller, id)
                && base > edge.entry_count
            {
                self.push_demoted_placed(module, Some(id));
            }
        }
        let pass = self.publication.entry_pass();
        let absolute = base.saturating_add(count);
        let growth = id.filter(|_| base > 0).map(|id| {
            let growth = self.publication.demoted_growth((caller, id), counter);
            growth.add(base, absolute)
        });
        let (counted_loss, counted_clean_exit) = self.coverage.count_loss();
        let Some(edge) = self.coverage_edge(caller, module) else {
            return;
        };
        if counted_loss {
            edge.coverage.counted_after_loss(counted_clean_exit);
        }
        if edge.count_calls(counter, absolute, growth) == 0 {
            return;
        }
        edge.entry_rose_pass = pass;
        edge.entry_first_seen_ns = Some(
            edge.entry_first_seen_ns
                .map_or(first_ns, |was| was.min(first_ns)),
        );
        edge.entry_last_seen_ns = edge.entry_last_seen_ns.max(Some(last_ns));
    }
}

impl CallerRegistry {
    /// More calls of an image that the module has already: no new row and no
    /// new image. An image past the bound of the module has no number of its
    /// own, so only the module's sum grows then.
    pub(super) fn apply_later_unidentified_calls(
        &mut self,
        key: &ModuleKey,
        cookie: DomainCookie,
        calls: u64,
    ) {
        let module = self.records.module_id(key);
        let Some(unbound) = module
            .and_then(|id| self.records.module_mut(id))
            .and_then(|module| module.unbound_use.as_mut())
        else {
            return;
        };
        unbound.entries = unbound.entries.saturating_add(calls);
        let Some(known) = unbound.images.get_mut(&cookie) else {
            return;
        };
        known.calls_at_least = known.calls_at_least.saturating_add(calls);
        let image = UnboundImage {
            cookie,
            pid_host: known.pid_host,
            first_call_ns: known.first_call_ns,
            calls,
            exe: known.exe.clone(),
        };
        let limit = self.unidentified.limits().global;
        self.insert_run_wide_unbound_image(limit, true, image);
    }

    /// The program of a row that was told with `calls` calls as one of an
    /// unidentified image is known: the exact reverse of what was told.
    pub(super) fn apply_take_back_unidentified(
        &mut self,
        key: &ModuleKey,
        cookie: DomainCookie,
        reason: UnboundReason,
        calls: u64,
    ) {
        let Some(id) = self.records.module_id(key) else {
            return;
        };
        let Some(module) = self.records.module_mut(id) else {
            return;
        };
        let Some(unbound) = module.unbound_use.as_mut() else {
            return;
        };
        unbound.rows = unbound.rows.saturating_sub(1);
        unbound.entries = unbound.entries.saturating_sub(calls);
        if let Some(rows) = unbound.reasons.get_mut(reason.code()) {
            *rows = rows.saturating_sub(1);
            if *rows == 0 {
                unbound.reasons.remove(reason.code());
            }
        }
        if let Some(known) = unbound.images.get_mut(&cookie) {
            known.calls_at_least = known.calls_at_least.saturating_sub(calls);
            if known.calls_at_least == 0 {
                unbound.images.remove(&cookie);
            }
        } else {
            unbound.pids_dropped = unbound.pids_dropped.saturating_sub(1);
        }
        let none_left = unbound.rows == 0;
        if none_left {
            module.unbound_use = None;
        }
        self.witness.take_back_module_row();
        self.take_back_run_wide_image(cookie, calls);
        if none_left {
            self.unidentified
                .witness_gap_memo
                .remove(&(key.clone(), UNBOUND_USE_SUBJECT));
            let told: Vec<RegistryGap> = (self.gaps().iter())
                .filter(|gap| gap.module == Some(id) && gap.subject == UNBOUND_USE_SUBJECT)
                .cloned()
                .collect();
            for gap in told {
                self.gap_log.classify(&gap, GapClass::Cleared);
            }
        }
    }

    /// The run-wide side of a row that is taken back. The image goes when no
    /// provider has it any more. One that was folded so long ago that its
    /// group is forgotten stays: which group to correct is not known.
    fn take_back_run_wide_image(&mut self, cookie: DomainCookie, calls: u64) {
        let held = (self.records.modules())
            .filter_map(|module| module.unbound_use.as_ref())
            .any(|unbound| unbound.images.contains_key(&cookie));
        let images = &mut self.unidentified;
        if let Some(known) = images.unidentified_images.get_mut(&cookie) {
            known.calls_at_least = known.calls_at_least.saturating_sub(calls);
            if !held {
                images.unidentified_images.remove(&cookie);
            }
            return;
        }
        let Some(group) = images.unidentified_fold_ring.get(&cookie).cloned() else {
            return;
        };
        let gone = u64::from(!held);
        if let Some(bucket) = images.unidentified_folded.get_mut(&group) {
            bucket.images = bucket.images.saturating_sub(gone);
            bucket.calls = bucket.calls.saturating_sub(calls);
            if bucket.images == 0 {
                images.unidentified_folded.remove(&group);
            }
        } else {
            images.unidentified_fold_overflow_images = images
                .unidentified_fold_overflow_images
                .saturating_sub(gone);
            images.unidentified_fold_overflow_calls = images
                .unidentified_fold_overflow_calls
                .saturating_sub(calls);
        }
        if !held {
            images.unidentified_folded_total = images.unidentified_folded_total.saturating_sub(1);
            images.unidentified_fold_ring.remove(&cookie);
            images
                .unidentified_fold_ring_order
                .retain(|folded| *folded != cookie);
        }
    }

    /// Insert `image` into the run-wide slice-1 image set: a
    /// retained image refreshes in place (earliest call kept, calls
    /// accumulated, first executable kept); a folded image inside
    /// the re-witness ring refreshes its bucket exactly (images
    /// unchanged — never a new image); a folded image past the ring
    /// window but still held by this row's module (which never
    /// folds) refreshes into the counted overflow (images
    /// unchanged, calls exact); anything else inserts new or, past
    /// the bound, saturates and counts as dropped. `module_refresh`
    /// is the row module's pre-insert membership: only a refresh
    /// the module already holds may take the overflow path, so a
    /// genuinely new cookie always inserts. Residual: a refresh on
    /// a module the cookie never touched, past the ring window
    /// (4096+ folds between touches), re-inserts as new — bounded
    /// by the run-wide cap and disclosed, never silent saturation.
    pub(super) fn insert_run_wide_unbound_image(
        &mut self,
        limit: usize,
        module_refresh: bool,
        image: UnboundImage,
    ) {
        if let Some(known) = self.unidentified.unidentified_images.get_mut(&image.cookie) {
            known.first_call_ns = known.first_call_ns.min(image.first_call_ns);
            known.calls_at_least = known.calls_at_least.saturating_add(image.calls);
            return;
        }
        if self
            .unidentified
            .unidentified_fold_ring
            .contains_key(&image.cookie)
        {
            self.refresh_folded_unbound_image(image);
            return;
        }
        if module_refresh {
            self.unidentified.unidentified_fold_overflow_calls = self
                .unidentified
                .unidentified_fold_overflow_calls
                .saturating_add(image.calls);
            return;
        }
        if self.unidentified.unidentified_images_saturated
            || self.unidentified_images() >= limit as u64
        {
            // The run-wide bound is lifetime, not retained: retention
            // folding drains the map after every apply while decisions
            // stagger across applies, so the map alone may never fill.
            // A genuinely new cookie past the total drops disclosed
            // instead of growing the count past the bound.
            self.unidentified.unidentified_images_saturated = true;
            self.unidentified.unidentified_pids_dropped = self
                .unidentified
                .unidentified_pids_dropped
                .saturating_add(1);
            return;
        }
        Self::insert_unbound_image(
            &mut self.unidentified.unidentified_images,
            &mut self.unidentified.unidentified_images_saturated,
            &mut self.unidentified.unidentified_pids_dropped,
            limit,
            image,
        );
    }

    /// Refresh one folded run-wide image inside the re-witness ring:
    /// the bucket's calls grow by the refresh and its first call
    /// stays minimal, while images, the pid sample and the
    /// representative executable stay untouched (the image is
    /// already counted once, already sampled, and resolve-once).
    /// When the ring remembers an overflowed group instead of a
    /// bucket — or the bucket is gone for any reason — the calls
    /// join the counted overflow instead. Images never move here.
    pub(super) fn refresh_folded_unbound_image(&mut self, image: UnboundImage) {
        let key = self
            .unidentified
            .unidentified_fold_ring
            .get(&image.cookie)
            .cloned();
        if let Some(key) = key
            && let Some(bucket) = self.unidentified.unidentified_folded.get_mut(&key)
        {
            bucket.calls = bucket.calls.saturating_add(image.calls);
            bucket.first_ns = bucket.first_ns.min(image.first_call_ns);
            return;
        }
        self.unidentified.unidentified_fold_overflow_calls = self
            .unidentified
            .unidentified_fold_overflow_calls
            .saturating_add(image.calls);
    }
}

impl CallerRegistry {
    /// Run-wide distinct unidentified caller images (slice 1): the
    /// published count — retained plus folded, exact, and a lower
    /// bound while [`Self::unidentified_images_saturated`].
    pub(crate) fn unidentified_images(&self) -> u64 {
        u64::try_from(self.unidentified.unidentified_images.len())
            .unwrap_or(u64::MAX)
            .saturating_add(self.unidentified.unidentified_folded_total)
    }

    /// The run-wide image set hit its bound. Sticky.
    pub(crate) fn unidentified_images_saturated(&self) -> bool {
        self.unidentified.unidentified_images_saturated
    }

    /// Bounded merged run-wide exe summary for the presentation:
    /// folded buckets plus retained images grouped alike, domains
    /// merged — every collected image in exactly one group, ranked
    /// busiest first, with the counted overflow past the group
    /// bound. At most [`UNBOUND_FOLD_GROUPS_MAX`] groups: further
    /// merged groups join the overflow with their images and calls,
    /// so groups plus overflow always reconcile to
    /// [`Self::unidentified_images`].
    pub(crate) fn unidentified_exe_summary(&self) -> UnboundExeSummary {
        let mut merged: HashMap<UnboundExeGroupKey, UnboundExeGroup> = HashMap::new();
        #[cfg(test)]
        self.note_registry_visits(self.unidentified.unidentified_folded.len());
        for (key, bucket) in &self.unidentified.unidentified_folded {
            merged
                .entry(key.group.clone())
                .or_insert_with(|| UnboundExeGroup::empty(key.group.clone(), bucket.exe.clone()))
                .merge(bucket);
        }
        #[cfg(test)]
        self.note_registry_visits(self.unidentified.unidentified_images.len());
        for pid in self.unidentified.unidentified_images.values() {
            let key = UnboundExeGroupKey::of(&pid.exe);
            merged
                .entry(key.clone())
                .or_insert_with(|| UnboundExeGroup::empty(key, pid.exe.clone()))
                .absorb(pid);
        }
        let mut groups: Vec<UnboundExeGroup> = merged.into_values().collect();
        groups.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.first_ns.cmp(&b.first_ns)));
        // The global oldest sample comes first: every group's sample
        // holds its oldest images, so the union of samples holds the
        // global oldest — but only before the drain below drops quiet
        // groups (with their older pids) past the group bound.
        let mut oldest: Vec<UnboundPid> = groups
            .iter()
            .flat_map(|group| group.sample.iter().cloned())
            .collect();
        oldest.sort_by_key(|pid| (pid.first_call_ns, pid.pid_host));
        oldest.truncate(UNBOUND_FOLD_SAMPLE);
        let mut overflow_images = self.unidentified.unidentified_fold_overflow_images;
        let mut overflow_calls = self.unidentified.unidentified_fold_overflow_calls;
        if groups.len() > UNBOUND_FOLD_GROUPS_MAX {
            for group in groups.drain(UNBOUND_FOLD_GROUPS_MAX..) {
                overflow_images = overflow_images.saturating_add(group.images);
                overflow_calls = overflow_calls.saturating_add(group.calls);
            }
        }
        debug_assert!(
            groups.len() <= UNBOUND_FOLD_GROUPS_MAX,
            "the merged summary keeps the group bound"
        );
        UnboundExeSummary {
            groups,
            overflow_images,
            overflow_calls,
            oldest,
        }
    }

    /// Distinct images (with their host pids) the run-wide bound
    /// turned away, saturating. Sticky.
    pub(crate) fn unidentified_pids_dropped(&self) -> u64 {
        self.unidentified.unidentified_pids_dropped
    }
}
