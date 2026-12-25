//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::merge::*;

mod merge;
mod users;

owned_state! {
    pub(in crate::discovery::engine) struct CarriedState {
        /// Test-only: [`Self::carried_rows_would_drop`] full-scan computations
        /// vs cache hits, cumulative per engine. Repeated quiet checks over
        /// unchanged inputs must hit, not recompute.
        #[cfg(test)]
        carried_drop_computations_for_test: u64,
        /// Test-only: see `carried_drop_computations_for_test`.
        #[cfg(test)]
        carried_drop_cache_hits_for_test: u64,
        /// Test-only: carrier-only pins reclaimed when their final carrier
        /// retired, cumulative per engine.
        #[cfg(test)]
        carrier_pins_reclaimed_for_test: u64,
        /// Rowless carrier pins that qualified for reclaim but waited
        /// past the per-rebuild cap ([`CARRIED_RETIRE_PER_ASSEMBLY`]).
        /// The next rebuild re-evaluates them first (a pin that regained
        /// rows or a co-owner drops out instead of reclaiming), so
        /// bulk reject/bind losses pace at one stride per rebuild like
        /// normalize drops. Non-empty defeats the quiet fast paths (see
        /// [`Self::carried_rows_would_drop`]), so the rollover always
        /// drains. Memory-only ids; each still pins its file until the
        /// reclaiming rebuild.
        carrier_reclaim_pending: BTreeSet<PinnedObjectId>,
        /// Whether the last inventory selection left any enumerated scope
        /// member outside the desired set (stashed once per tick, beside the
        /// selection itself, so every path — pressure, zero-cap, over-cap and
        /// under-cap — maintains it). An unselected member is unscanned with
        /// no arrival mark and no queued work, so
        /// [`Self::carried_absence_proven`] requires this to be false: spare
        /// view capacity alone cannot prove no unscanned member sits outside
        /// the admitted set (cooling and otherwise excluded members are the
        /// isolated shape). Same freshness as the arrival marks and queues:
        /// last tick's membership state; no carrier exists before the first
        /// tick stashes it.
        last_selection_deferred_any: bool,
        /// Whether the last scope walk enumerated every member (stashed once
        /// per inventory tick beside the selection bit, and once per
        /// conservative replay by the newcomer-mark freshen). A cgroup member
        /// outside the observer's PID namespace lists as `0` and is omitted
        /// from the PID set with a skip; an unreadable `cgroup.procs` or
        /// directory entry likewise hides members. Absence must be proven
        /// over the full member set, so [`Self::carried_absence_proven`]
        /// requires this to be true: on a partial walk every carrier is kept
        /// and the walk's skips stay filed as the named gap. Distinct from
        /// the selection bit (a complete walk that deferred a listed member).
        /// Defaults true so direct-candidate tests (no tick walked) read as
        /// complete; the first tick/replay stashes the real verdict before
        /// any retirement can use it, and no carrier exists before then.
        last_scope_walk_complete: bool,
        /// Cached [`Self::carried_rows_would_drop`] verdict, qualified by the
        /// exact tick signals that feed it plus the commit-epoch lengths.
        /// Quiet checks (the tick idle gate and both candidate fast-path
        /// gates) ask the same question every tick; without this each asks a
        /// full nested interface/table scan (2,346 entry comparisons for one
        /// 68-entry table). The cache is invalidated on every commit epoch
        /// (inside [`Self::refresh_held_view_ids`], which runs beside every
        /// modules/views assignment except the terminal graph install that
        /// ends the capture), so within one epoch modules/views are fixed and
        /// the tick signals below are the only varying inputs — the key is
        /// exact. A hit returns O(1); a miss recomputes once and stores.
        carried_drop_cache: Option<CarriedDropCache>,
        /// Who was looked at for the files whose last known user ended.
        users: users::UsersLooked,
    }
}

impl CarriedState {
    /// An inventory selection ended; `deferred_any` says whether it left
    /// an enumerated scope member out.
    pub(in crate::discovery::engine) fn note_selection(&mut self, deferred_any: bool) {
        self.last_selection_deferred_any = deferred_any;
    }

    /// A scope walk ended; `complete` says whether it listed every member.
    pub(in crate::discovery::engine) fn note_scope_walk(&mut self, complete: bool) {
        self.last_scope_walk_complete = complete;
    }

    /// Committed modules or views changed: the cached drop verdict no
    /// longer qualifies.
    pub(in crate::discovery::engine) fn note_commit(&mut self) {
        self.carried_drop_cache = None;
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            #[cfg(test)]
            carried_drop_computations_for_test: 0,
            #[cfg(test)]
            carried_drop_cache_hits_for_test: 0,
            #[cfg(test)]
            carrier_pins_reclaimed_for_test: 0,
            carrier_reclaim_pending: BTreeSet::new(),
            last_selection_deferred_any: false,
            last_scope_walk_complete: true,
            carried_drop_cache: None,
            users: users::UsersLooked::default(),
        }
    }
}

/// Cached carrier-drop verdict with its exact qualifying key (F3a).
/// Within one commit epoch (see `carried_drop_cache`) the only inputs
/// to [`Engine::carried_rows_would_drop`] that can vary are the six
/// tick signals below; modules/views are fixed. Lengths are included
/// so a direct modules/views mutation with a different length (test
/// seams) cannot read a stale verdict; same-length content swaps still
/// require a commit (which invalidates) in production.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct CarriedDropCache {
    pub(super) verdict: bool,
    absence_proven: bool,
    pub(super) walk_complete: bool,
    pub(super) marks_empty: bool,
    pub(super) refresh_empty: bool,
    pub(super) held_back_empty: bool,
    pub(super) spare_capacity: bool,
    pub(super) selection_deferred: bool,
    pub(super) modules_len: usize,
    views_len: usize,
}

impl Engine {
    /// Fresh tables the per-module merge cap dropped. Test-only: the
    /// harvest path names drops on the diagnostics channel in product.
    #[cfg(test)]
    pub(crate) fn merge_tables_dropped(&self) -> u64 {
        self.learn.tables_dropped()
    }

    /// Fresh live tables the per-module live allowance dropped.
    #[cfg(test)]
    pub(crate) fn merge_live_tables_dropped(&self) -> u64 {
        self.losses.merge_live_tables_dropped
    }

    /// Union one module and accumulate the per-module caps' counted
    /// overflow: every rebuild and publication path merges through this
    /// one line, so a refused table is never silent. (The run-learned
    /// harvest merges its own store field directly and absorbs through
    /// `absorb_merge_overflow` below — same choke, split for the borrow.)
    /// Heuristic overflow counts; live overflow counts and marks live
    /// loss with its named gap (a dropped observation fails visible).
    pub(super) fn merge_tables_marked(
        &mut self,
        modules: &mut Vec<ScannedModule>,
        incoming: ScannedModule,
    ) {
        let overflow = merge_scanned_module(modules, incoming);
        self.absorb_merge_overflow(overflow);
    }

    /// Accumulate one union's counted overflow, marking live loss for
    /// live overflow. The single counting choke behind
    /// `merge_tables_marked`, the run-learned harvest, and the
    /// carried-carrier unions (via `normalize_carried_modules`).
    pub(super) fn absorb_merge_overflow(&mut self, overflow: MergeOverflow) {
        self.learn.note_tables_dropped(overflow.dropped);
        if overflow.live_dropped > 0 {
            self.losses.add_dropped_live_tables(overflow.live_dropped);
            self.mark_live_loss(MERGE_LIVE_OVERFLOW_SUBJECT, &merge_live_overflow_reason());
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: live table merge dropped {} live tables past the per-module live allowance ({} total)",
                    overflow.live_dropped,
                    self.losses.merge_live_tables_dropped(),
                );
            }
        }
    }

    /// Whether a carried object with no live row is proven unmapped:
    /// the last scope walk enumerated every member, no arrival-timing
    /// mark waits, no queued or deferred discovery work could still map
    /// it, the last selection desired every enumerated member, and spare
    /// view capacity remains. Timing marks alone never prove absence:
    /// over-cap passes leave enumerated members unadmitted with no mark,
    /// and mark insertion itself refuses at its cap — and spare capacity
    /// alone never proves it either, since selection excludes cooling and
    /// otherwise deferred members without marking them. The walk arm (the
    /// stashed last-walk completeness bit) is required first: a partial
    /// walk omits members no other arm sees (a `0` row outside the PID
    /// namespace, an unreadable `cgroup.procs`), so absence over a partial
    /// member set never proves. The selection arm (the stashed last-tick
    /// deferral bit) is the exact signal the proof needs for a complete
    /// walk; the capacity arm stays as defense-in-depth (retention holds
    /// while full). Once drained, every listed pid is desired and
    /// admitted, so absence re-proves on the first complete, serviced walk.
    /// At last no listed process maps the file (`users`), which this does not
    /// look up itself.
    pub(super) fn carried_absence_proven(&self) -> bool {
        self.nothing_waits_for_a_scan() && self.all_users_looked_for()
    }

    fn nothing_waits_for_a_scan(&self) -> bool {
        self.carried.last_scope_walk_complete
            && self.newcomer.no_arrivals()
            && self.refresh_queue.is_empty()
            && self.newcomer.none_held_back()
            && self.view_table.views().len() < self.turnover.scan_limit()
            && !self.carried.last_selection_deferred_any
    }

    /// The same, after looking at the processes that were not looked at yet.
    pub(super) fn prove_carried_absence(&mut self) -> bool {
        if self.nothing_waits_for_a_scan() {
            self.look_for_carried_users();
        }
        self.carried_absence_proven()
    }

    /// Whether every process that used a committed module's file is proven to
    /// be gone, so that its row leaves the plan without a loss. Either each
    /// process that the committed rows name ended (its own generation, never a
    /// pid missing from a list), or the row was carried past them and a
    /// finished scan of every member shows that nobody maps the file.
    pub(super) fn last_users_proven_gone(
        &self,
        module: &plan::ModuleSummary,
        exited_views: &BTreeSet<ProcessViewId>,
    ) -> bool {
        let users: BTreeSet<_> = self
            .publish
            .modules()
            .iter()
            .filter(|row| row.object == module.object)
            .map(|row| row.scanned.view)
            .collect();
        !users.is_empty()
            && users.iter().all(|user| {
                if *user == Self::CARRIED_VIEW_ID {
                    self.carried_absence_proven()
                } else {
                    exited_views.contains(user) || self.exit_proven_and_released(*user)
                }
            })
    }

    /// True when a committed carried row would drop on a full rebuild:
    /// live rows preserve everything it supplies (redundant), or no
    /// live row maps its object while absence is proven (unmapped).
    /// Mirrors [`normalize_carried_modules`] over committed state (the
    /// committed object stands in for pin resolution, and every
    /// committed carrier is riding, never newly carried). The
    /// quiet-tick fast paths check this so they never shelter a
    /// droppable carrier; with no carriers committed the scan
    /// short-circuits false. Rollover reclaim waits count as
    /// would-drop too: rowless pins past the prune cap still pin
    /// their files, and only a full rebuild drains them. The verdict
    /// is cached by the exact commit-epoch key (see
    /// `carried_drop_cache`): repeated quiet checks over unchanged
    /// inputs pay O(1) instead of re-running the nested
    /// interface/table scan every tick (INV-2). The rollover check
    /// bypasses the cache (engine state, not a cache key).
    pub(super) fn carried_rows_would_drop(&mut self) -> bool {
        // Rollover first: outstanding reclaim work forces the full
        // rebuild even with no rows left to drop.
        if !self.carried.carrier_reclaim_pending.is_empty() {
            return true;
        }
        // O(1) key first: with no carriers the answer is false without
        // consulting the cache at all.
        if !self
            .publish
            .modules()
            .iter()
            .any(|module| module.scanned.view == Self::CARRIED_VIEW_ID)
        {
            return false;
        }
        let absence_proven = self.prove_carried_absence();
        let key = CarriedDropCache {
            verdict: false,
            absence_proven,
            walk_complete: self.carried.last_scope_walk_complete,
            marks_empty: self.newcomer.no_arrivals(),
            refresh_empty: self.refresh_queue.is_empty(),
            held_back_empty: self.newcomer.none_held_back(),
            spare_capacity: self.view_table.views().len() < self.turnover.scan_limit(),
            selection_deferred: self.carried.last_selection_deferred_any,
            modules_len: self.publish.modules().len(),
            views_len: self.view_table.views().len(),
        };
        if let Some(cached) = self.carried.carried_drop_cache
            && cached.absence_proven == key.absence_proven
            && cached.walk_complete == key.walk_complete
            && cached.marks_empty == key.marks_empty
            && cached.refresh_empty == key.refresh_empty
            && cached.held_back_empty == key.held_back_empty
            && cached.spare_capacity == key.spare_capacity
            && cached.selection_deferred == key.selection_deferred
            && cached.modules_len == key.modules_len
            && cached.views_len == key.views_len
        {
            #[cfg(test)]
            {
                self.carried.carried_drop_cache_hits_for_test = self
                    .carried
                    .carried_drop_cache_hits_for_test
                    .saturating_add(1);
            }
            return cached.verdict;
        }
        #[cfg(test)]
        {
            self.carried.carried_drop_computations_for_test = self
                .carried
                .carried_drop_computations_for_test
                .saturating_add(1);
        }
        let live: BTreeSet<ProcessViewId> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .collect();
        let mut live_by_object: BTreeMap<PinnedObjectId, Vec<&ScannedModule>> = BTreeMap::new();
        for module in self
            .publish
            .modules()
            .iter()
            .filter(|module| live.contains(&module.scanned.view))
        {
            live_by_object
                .entry(module.object)
                .or_default()
                .push(&module.scanned);
        }
        let verdict = self
            .publish
            .modules()
            .iter()
            .filter(|module| module.scanned.view == Self::CARRIED_VIEW_ID)
            .any(|module| match live_by_object.get(&module.object) {
                None => absence_proven,
                Some(rows) => carrier_covered_by_live(&module.scanned, rows),
            });
        self.carried.carried_drop_cache = Some(CarriedDropCache { verdict, ..key });
        verdict
    }

    /// Reclaims carrier-only pins whose final carrier just retired.
    /// `pre_carriers` holds the pinned objects that had carrier rows
    /// before this rebuild's row-loss arms ran (normalize, rejection,
    /// binding); `bound` holds the final surviving rows and `pins`
    /// the post-bind pin store. An object whose rows are all gone
    /// still holds its opened file and raw aliases in the pin store
    /// (the exit commit carried the pin while shedding the old
    /// view's claims) — for an otherwise unowned provider that share
    /// pins the file and blocks handle-table reaping forever. Each
    /// such object is removed only when no co-owner still needs it:
    /// no rows (any view, including live and run-learned), no
    /// claims, no raw aliases (view-owned or global), no selection
    /// claim/table/binding reference, no manifest-fallback
    /// replacement, and no prearm watch or witness. Shared
    /// dependencies survive (a live row or any other owner keeps the
    /// pin). Runs once per rebuild, after every row-loss arm, so
    /// normalize, rejection and binding losses all retire through
    /// this one path. Removes at most one stride per rebuild across
    /// every row-loss arm (normalize caps its own drops upstream,
    /// but rejection and binding drop uncapped, so the bound lives
    /// here where the closes happen); qualifying pins past the cap
    /// roll over to [`Self::carrier_reclaim_pending`] for the next
    /// rebuild, which re-evaluates them first. Closes ride the
    /// commit swap, like the view-retirement reclaim. Returns how
    /// many pins were removed.
    pub(super) fn prune_retired_carrier_pins(
        &mut self,
        pins: &mut PinnedObjects,
        pre_carriers: &BTreeSet<PinnedObjectId>,
        bound: &[ReconciledModule],
    ) -> usize {
        if pre_carriers.is_empty() && self.carried.carrier_reclaim_pending.is_empty() {
            return 0;
        }
        let rowed: BTreeSet<PinnedObjectId> = bound.iter().map(|module| module.object).collect();
        let claimless = pins.carried_ids();
        let aliased = pins.raw_aliased_ids();
        // Co-owner references, prebuilt once per rebuild: scanning
        // these collections per retiring id would repeat the walks
        // per candidate. Each leg below matches the guard it
        // precomputes exactly (see the per-clause twins).
        let mut selection_referenced: BTreeSet<PinnedObjectId> = BTreeSet::new();
        selection_referenced.extend(
            self.selection
                .claims()
                .keys()
                .flat_map(|key| [key.hook_owner, key.selected_object]),
        );
        selection_referenced.extend(self.selection.tables().values().map(|fact| fact.object));
        selection_referenced.extend(
            self.selection
                .bindings()
                .values()
                .map(|binding| binding.object),
        );
        let manifest_referenced: BTreeSet<PinnedObjectId> = self
            .publish
            .scan_counters()
            .manifest_fallbacks
            .iter()
            .map(|fallback| fallback.replacement)
            .collect();
        // Rollover first (older losses drain before new ones), then
        // this rebuild's newly rowless carriers, each in id order.
        let mut candidates: Vec<PinnedObjectId> = Vec::new();
        candidates.extend(self.carried.carrier_reclaim_pending.iter().copied());
        candidates.extend(
            pre_carriers
                .iter()
                .copied()
                .filter(|id| !self.carried.carrier_reclaim_pending.contains(id)),
        );
        let mut removed = 0usize;
        let mut rolled: BTreeSet<PinnedObjectId> = BTreeSet::new();
        for id in candidates {
            if rowed.contains(&id) {
                continue;
            }
            if !claimless.contains(&id) {
                continue;
            }
            if aliased.contains(&id) {
                continue;
            }
            if selection_referenced.contains(&id) {
                continue;
            }
            if manifest_referenced.contains(&id) {
                continue;
            }
            if self.prearm_watch.watches().watches().contains_key(&id) {
                continue;
            }
            if self.prearm_watch.has_verdict(id) {
                continue;
            }
            if removed >= CARRIED_RETIRE_PER_ASSEMBLY {
                rolled.insert(id);
                continue;
            }
            if pins.remove_unowned_object(id) {
                removed = removed.saturating_add(1);
                #[cfg(test)]
                {
                    self.carried.carrier_pins_reclaimed_for_test = self
                        .carried
                        .carrier_pins_reclaimed_for_test
                        .saturating_add(1);
                }
            }
            // A failed removal holds nothing (the entry is already
            // gone, e.g. a rollover id from a discarded candidate):
            // it drops here instead of rolling over again.
        }
        self.carried.carrier_reclaim_pending = rolled;
        removed
    }

    /// Reserved owner for carried module rows: an exited view's rows for
    /// still-attached objects are re-owned here on the removal tick
    /// (merged by [`CarriedModuleKey`]) so the numeric ID recycles at
    /// once instead of staying held while the row rides. Like the
    /// run-learned owner, never allocated and never a live view: the
    /// rebuild choke denies it claims (carried rows bind but file
    /// nothing, exactly as before), and it never enters currency,
    /// stale or admission checks. No `ProcessView` ever carries this
    /// ID, and no engine path may open, retain, refresh or retire it.
    pub(crate) const CARRIED_VIEW_ID: ProcessViewId = ProcessViewId::CARRIED;
}
