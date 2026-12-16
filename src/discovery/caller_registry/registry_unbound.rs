//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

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
        if self.unidentified_images.len() <= UNBOUND_RETAINED_MAX {
            return;
        }
        #[cfg(test)]
        self.note_registry_visits(self.unidentified_images.len());
        let mut order: Vec<(DomainCookie, u64, u32)> = self
            .unidentified_images
            .iter()
            .map(|(cookie, pid)| (*cookie, pid.first_call_ns, pid.pid_host))
            .collect();
        order.sort_by_key(|a| (a.1, a.2));
        let victims = order.len() - UNBOUND_RETAINED_MAX;
        for (cookie, _, _) in order.into_iter().take(victims) {
            let Some(pid) = self.unidentified_images.remove(&cookie) else {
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
        self.unidentified_folded_total = self.unidentified_folded_total.saturating_add(1);
        if let Some(bucket) = self.unidentified_folded.get_mut(&key) {
            bucket.absorb(&pid);
        } else if self.unidentified_folded.len() >= UNBOUND_FOLD_GROUPS_MAX {
            self.unidentified_fold_overflow_images =
                self.unidentified_fold_overflow_images.saturating_add(1);
            self.unidentified_fold_overflow_calls = self
                .unidentified_fold_overflow_calls
                .saturating_add(pid.calls_at_least);
        } else {
            let mut bucket = UnboundExeGroup::empty(key.group.clone(), pid.exe.clone());
            bucket.absorb(&pid);
            self.unidentified_folded.insert(key.clone(), bucket);
        }
        self.remember_folded_cookie(cookie, key);
    }

    /// Remember one folded cookie with its fold key, FIFO-evicting
    /// past [`UNBOUND_FOLD_RING_MAX`]: the bounded re-witness index.
    /// Each cookie folds once (a ring cookie never re-inserts as
    /// new), so the order queue holds no duplicates.
    pub(super) fn remember_folded_cookie(&mut self, cookie: DomainCookie, key: UnboundFoldKey) {
        self.unidentified_fold_ring.insert(cookie, key);
        self.unidentified_fold_ring_order.push_back(cookie);
        while self.unidentified_fold_ring.len() > UNBOUND_FOLD_RING_MAX {
            let Some(oldest) = self.unidentified_fold_ring_order.pop_front() else {
                break;
            };
            self.unidentified_fold_ring.remove(&oldest);
        }
        debug_assert!(
            self.unidentified_fold_ring.len() <= UNBOUND_FOLD_RING_MAX,
            "the folded-cookie ring keeps its bound"
        );
    }

    /// Whether the run-wide image set holds `cookie`: the O(1)
    /// retained index. A cookie the saturated run-wide set dropped
    /// but a module set kept misses the retained backfill and keeps
    /// its provisional verdict (an honest unknown, disclosed through
    /// the saturation accounting) — the price of never scanning
    /// every module per EXEC.
    #[cfg_attr(not(test), allow(dead_code))] // Retention twins pin the index; production gates on the ring window.
    pub(crate) fn has_unbound_image(&self, cookie: DomainCookie) -> bool {
        self.unidentified_images.contains_key(&cookie)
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
        self.unidentified_images.contains_key(&cookie)
            || self.unidentified_fold_ring.contains_key(&cookie)
    }

    /// Test-only: folded cookies remembered in the re-witness ring.
    #[cfg(test)]
    pub(crate) fn fold_ring_len_for_test(&self) -> usize {
        self.unidentified_fold_ring.len()
    }

    /// Backfill one joined executable into every image set holding
    /// `cookie` (the EXEC arrived after the row staged). Unknown
    /// cookies attach nowhere and refuse nothing.
    pub(crate) fn attach_unbound_exe(&mut self, cookie: DomainCookie, exe: UnboundExe) {
        if let Some(known) = self.unidentified_images.get_mut(&cookie) {
            known.exe = exe.clone();
        }
        #[cfg(test)]
        self.note_registry_visits(self.modules.len());
        for module in self.modules.values_mut() {
            if let Some(unbound) = module.unbound_use.as_mut()
                && let Some(known) = unbound.images.get_mut(&cookie)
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
            dev: 0,
            ino: 0,
            path: None,
            resolution: ExeResolution::ExecRecordLost,
            identity_candidates: Vec::new(),
        };
        #[cfg(test)]
        self.note_registry_visits(self.unidentified_images.len());
        for (cookie, known) in self.unidentified_images.iter_mut() {
            if cookie.domain() == domain && known.exe.resolution == ExeResolution::NoExecRecord {
                known.exe = lost.clone();
            }
        }
        #[cfg(test)]
        self.note_registry_visits(self.unidentified_folded.len());
        let moving: Vec<UnboundFoldKey> = self
            .unidentified_folded
            .keys()
            .filter(|key| {
                key.domain == domain
                    && matches!(
                        key.group,
                        UnboundExeGroupKey::Unknown(ExeResolution::NoExecRecord, _, _)
                    )
            })
            .cloned()
            .collect();
        for key in moving {
            let Some(bucket) = self.unidentified_folded.remove(&key) else {
                continue;
            };
            let target = UnboundFoldKey {
                domain,
                group: UnboundExeGroupKey::Unknown(ExeResolution::ExecRecordLost, 0, 0),
            };
            if let Some(lost_bucket) = self.unidentified_folded.get_mut(&target) {
                lost_bucket.merge(&bucket);
            } else {
                let mut merged = UnboundExeGroup::empty(target.group.clone(), lost.clone());
                merged.merge(&bucket);
                self.unidentified_folded.insert(target.clone(), merged);
            }
            // The re-witness ring follows the flip: a refresh of a
            // flipped cookie accumulates into the lost bucket, never
            // a resurrected provisional one.
            #[cfg(test)]
            self.note_registry_visits(self.unidentified_fold_ring.len());
            for ring_key in self.unidentified_fold_ring.values_mut() {
                if *ring_key == key {
                    *ring_key = target.clone();
                }
            }
        }
        #[cfg(test)]
        self.note_registry_visits(self.modules.len());
        for module in self.modules.values_mut() {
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
        if self.witness_gap_memo.contains(&memo) {
            return;
        }
        if self.witness_gap_memo.len() < self.limits.max_gaps {
            self.witness_gap_memo.insert(memo);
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

    /// One absolute count install: only a strict advance moves the
    /// count or last-seen. Equal-or-less re-reads (a stale refresh, a
    /// repeated first sight) change nothing, so recency always names
    /// the read that observed the rise. Retired callers are not frozen
    /// out: like a witness, the count is pre-exit history arriving
    /// late. Coverage notes never invent edges (one memoized gap).
    pub(super) fn apply_counted_install(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        count: u64,
        first_ns: u64,
        last_ns: u64,
    ) {
        if let Some(id) = self.modules_by_key.get(module).copied() {
            self.dirty_observe_pairs.insert((caller, id));
        }
        let pass = self.entry_pass;
        let counted_loss = self.counted_loss;
        let counted_clean_exit = self.counted_clean_exit;
        let Some(edge) = self.coverage_edge(caller, module) else {
            return;
        };
        if counted_loss {
            if !edge.coverage.lossy {
                edge.coverage.clean_exit = counted_clean_exit;
            }
            edge.coverage.lossy = true;
        }
        if count > edge.entry_count {
            edge.entry_rose_pass = pass;
            if count == MAX_EDGE_ENTRY_COUNT {
                edge.entry_count = MAX_EDGE_ENTRY_COUNT;
                edge.entry_saturated = true;
            } else {
                edge.entry_count = count;
            }
            edge.entry_first_seen_ns = Some(
                edge.entry_first_seen_ns
                    .map_or(first_ns, |was| was.min(first_ns)),
            );
            // Recency survives saturation: the count stops,
            // last-seen does not.
            edge.entry_last_seen_ns = Some(last_ns);
        }
    }

    /// Merge one demoted placement into the (module, subject) counted
    /// row: the first placement retains one module-level row, later
    /// placements rewrite it in place with the new placement count.
    /// The row keeps `repeats` 1 (consumers multiply count by
    /// repeats, so a summed row must not count placements there). A
    /// suppressed aggregate counts once per (module, subject), never
    /// once per merged placement.
    /// Count one demoted placement into the (module, subject)
    /// accumulator, keeping the module resolved at the first
    /// placement. Nothing retains mid-run; the settle disclosure
    /// retains one immutable row per key.
    pub(super) fn push_demoted_placed(&mut self, key: &ModuleKey, module: Option<ModuleId>) {
        let aggregate = self
            .demoted_placed_aggregates
            .entry((key.clone(), DEMOTED_COUNT_PLACED))
            .or_insert(DemotedPlacedAggregate {
                placements: 0,
                module: None,
            });
        aggregate.placements = aggregate.placements.saturating_add(1);
        if aggregate.module.is_none() {
            aggregate.module = module;
        }
    }

    /// Applies one staged unproven-seed exclusion: the publication's
    /// mappings have committed, so placement resolves against the
    /// same edges the witness staged just after sees (never the
    /// pre-publish snapshot; only edge-pure mutations may intervene).
    /// A single recorder is unambiguous; several
    /// candidates resolve through the same placement rule the count
    /// takes (unique edged sharer wins); anything else discloses
    /// module-less rather than guessing. Never silent either way.
    pub(super) fn apply_unproven_seed_excluded(&mut self, caller: CallerId, modules: &[ModuleKey]) {
        match modules {
            [key] => {
                let module = self.module_id_for(key);
                self.push_unproven_seed_excluded(key, module);
            }
            [] => self.record_unproven_seed_excluded_immediate(0),
            _ => match self.place_bound_row(caller, modules) {
                RowPlacement::Edge { key, id } => {
                    self.push_unproven_seed_excluded(&key, Some(id));
                }
                RowPlacement::NoMapping { .. }
                | RowPlacement::Unresolved
                | RowPlacement::Shared => {
                    self.record_unproven_seed_excluded_immediate(modules.len())
                }
            },
        }
    }

    /// Count one unproven-seed exclusion into the (module, subject)
    /// accumulator, keeping the module resolved at the first
    /// exclusion. Nothing retains mid-run; the settle disclosure
    /// retains one immutable row per key. Crate-visible: the bind
    /// site lives in the coordinator, not the registry.
    pub(crate) fn push_unproven_seed_excluded(
        &mut self,
        key: &ModuleKey,
        module: Option<ModuleId>,
    ) {
        let aggregate = self
            .unproven_seed_excluded_aggregates
            .entry((key.clone(), UNPROVEN_SETUP_SEED_EXCLUDED))
            .or_insert(UnprovenSeedAggregate {
                exclusions: 0,
                module: None,
            });
        aggregate.exclusions = aggregate.exclusions.saturating_add(1);
        if aggregate.module.is_none() {
            aggregate.module = module;
        }
    }

    /// Records one unproven-seed exclusion immediately (no module key
    /// to aggregate under): the apply step's fallback when no module
    /// resolved. Retained in the same publication via `push_gap`
    /// (like witness gaps), never staged another round. Same subject
    /// as the aggregated row; the reason names the candidate count
    /// instead of claiming a module.
    pub(crate) fn record_unproven_seed_excluded_immediate(&mut self, candidates: usize) {
        self.push_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: UNPROVEN_SETUP_SEED_EXCLUDED.to_string(),
            reason: unproven_seed_excluded_ambiguous_reason(1, candidates),
            budget: None,
            units: None,
        });
    }

    /// One demoted count install (round 4, re-place): growth past the
    /// pair's accounted `base` accumulates onto the edge. The install
    /// is the edge's publication-start count plus the covered growth
    /// staged this publication — exact across any number of reads per
    /// commit — and still honors strict advance (an edge another pair
    /// already carried past the install keeps its maximum). Growth
    /// starting past the edge's publication-start count merges into
    /// the module's counted marker: the placed count is
    /// segment-relative, so per-segment exactness is unverifiable
    /// (round 4, window anchor).
    pub(super) fn apply_demoted_use(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        growth: u64,
        first_ns: u64,
        last_ns: u64,
        base: u64,
    ) {
        let id = self.modules_by_key.get(module).copied();
        let base_edge =
            id.and_then(|id| self.edges.get(&(caller, id)).map(|edge| edge.entry_count));
        let Some((id, base_edge)) = id.zip(base_edge) else {
            let _ = self.coverage_edge(caller, module);
            return;
        };
        if base > base_edge {
            self.push_demoted_placed(module, Some(id));
        }
        let absolute = base.saturating_add(growth);
        let state = self
            .demoted_place_growth
            .entry((caller, id))
            .or_insert(DemotedGrowth {
                base_edge,
                segments: Vec::new(),
            });
        state.segments.push((base, absolute, first_ns, last_ns));
        let (first_ns, last_ns) = state.stamps();
        let install = state.base_edge.saturating_add(state.total());
        self.apply_counted_install(caller, module, install, first_ns, last_ns);
    }
}
