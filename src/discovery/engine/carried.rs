//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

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
    pub(super) walk_complete: bool,
    pub(super) marks_empty: bool,
    pub(super) refresh_empty: bool,
    pub(super) held_back_empty: bool,
    pub(super) spare_capacity: bool,
    pub(super) selection_deferred: bool,
    pub(super) modules_len: usize,
    views_len: usize,
}

/// Counted overflow from one `merge_scanned_module` union: heuristic
/// tables the speculative cap dropped, and live tables the live
/// allowance dropped. Callers accumulate both on the engine; live
/// drops additionally mark live loss (fail-visible, never silent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct MergeOverflow {
    pub(super) dropped: u64,
    pub(super) live_dropped: u64,
}

/// Truncate an over-cap module before it enters the store: proven
/// (live-returned) tables sort first so the tail that drops and counts
/// is speculative, interfaces that pointed at a dropped table keep
/// their row with no table link, and the finished claim clears (a
/// truncating skip, like any other: the stored module no longer spans
/// the whole surface, so the sole-complete grant must not fire on it).
/// Live tables among the dropped tail (only past 64 live in one fresh
/// module) count as live overflow, like the union arm below.
pub(super) fn truncate_module_tables_to_cap(module: &mut ScannedModule) -> MergeOverflow {
    if module.tables.len() <= MAX_MERGED_TABLES_PER_MODULE {
        return MergeOverflow::default();
    }
    if module.tables.iter().any(|table| table.live_return) {
        // Stable partition, live first: an observed return proves the
        // provider serves calls through its table, so proof survives
        // the speculative cap. Interface links follow their tables
        // through the permutation; a stale link unlinks (fail-closed,
        // like a dropped table in the union below).
        let mut indexed: Vec<(usize, ScannedTable)> = std::mem::take(&mut module.tables)
            .into_iter()
            .enumerate()
            .collect();
        indexed.sort_by_key(|(_, table)| !table.live_return);
        let mut remap = vec![0usize; indexed.len()];
        module.tables.reserve(indexed.len());
        for (new, (old, table)) in indexed.into_iter().enumerate() {
            remap[old] = new;
            module.tables.push(table);
        }
        for interface in &mut module.interfaces {
            interface.table = interface.table.and_then(|index| remap.get(index).copied());
        }
    }
    let dropped = module.tables.len() - MAX_MERGED_TABLES_PER_MODULE;
    let dropped_live = module.tables[MAX_MERGED_TABLES_PER_MODULE..]
        .iter()
        .filter(|table| table.live_return)
        .count();
    module.tables.truncate(MAX_MERGED_TABLES_PER_MODULE);
    for interface in &mut module.interfaces {
        if interface
            .table
            .is_some_and(|index| index >= MAX_MERGED_TABLES_PER_MODULE)
        {
            interface.table = None;
        }
    }
    module.tables_scan_finished = false;
    MergeOverflow {
        dropped: u64::try_from(dropped - dropped_live).unwrap_or(u64::MAX),
        live_dropped: u64::try_from(dropped_live).unwrap_or(u64::MAX),
    }
}

/// Same-file identity for carried module rows: [`merge_scanned_module`]'s
/// push key minus the view. Rows an exited view leaves behind merge under
/// one reserved owner per file, so 1100 sequential mappers of one provider
/// commit one row, not 1100.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct CarriedModuleKey {
    pub(super) mount_namespace: crate::process::MountNamespaceId,
    pub(super) key: ObjectKey,
    pub(super) path: String,
    pub(super) pre_copy_up: Option<u32>,
}

/// Union `incoming` into its same-file module, or file it beside its
/// ABI-mismatched twin. Returns the fresh tables the per-module caps
/// dropped (counted overflow, never silent): callers accumulate both
/// counters on the engine and mark live loss for live overflow.
/// Identical tables dedup free and never count, and live-returned
/// tables admit past the speculative cap (proof, never speculation) —
/// up to the live allowance per module, past which fresh live tables
/// drop counted like heuristics.
pub(super) fn merge_scanned_module(
    modules: &mut Vec<ScannedModule>,
    mut incoming: ScannedModule,
) -> MergeOverflow {
    let Some(position) = modules.iter().position(|module| {
        module.view == incoming.view
            && module.mount_namespace == incoming.mount_namespace
            && module.key == incoming.key
            && module.path == incoming.path
            && module.pre_copy_up == incoming.pre_copy_up
    }) else {
        let dropped = truncate_module_tables_to_cap(&mut incoming);
        modules.push(incoming);
        return dropped;
    };
    if matches!(
        (modules[position].decoder_abi, incoming.decoder_abi),
        (Some(existing), Some(incoming)) if existing != incoming
    ) {
        let dropped = truncate_module_tables_to_cap(&mut incoming);
        modules.push(incoming);
        return dropped;
    }
    let existing = &mut modules[position];
    if existing.decoder_abi.is_none() {
        existing.decoder_abi = incoming.decoder_abi;
    }
    // Same-file double-load evidence unions (F7d): an incomplete,
    // revalidated memory rescan merges newly found modules into
    // retained ones, and neither side may drop the other's positive
    // verdict — a partial pass that sees one load is not fresh
    // evidence of one load, and a newly detected double-load must
    // land on its retained module. Clearing happens only by
    // complete-scan replacement (fresh `found` evidence rebuilds
    // the view's modules outright), never by union. The load count
    // keeps the maximum for the same reason: a partial pass that
    // sees fewer loads is not fresh evidence of fewer loads.
    existing.double_loaded |= incoming.double_loaded;
    existing.same_file_loads = existing.same_file_loads.max(incoming.same_file_loads);
    // Attempt-ness unions: a decode attempted on either side counts,
    // and a union never drops the other's attempt.
    existing.table_decode_attempted |= incoming.table_decode_attempted;
    // The finished flag ANDs over static tables: both scans must have
    // finished, and the union must add no new static table (a new static
    // table means neither scan alone saw the whole surface). Live tables
    // are runtime observations, not scan findings: a union that only
    // adds or merges live tables leaves the finished scan's completeness
    // claim intact — no second static table is hiding. Like the load
    // count, only a complete-scan replacement re-proves finished-ness,
    // never a union.
    let finished_before = existing.tables_scan_finished;
    let incoming_finished = incoming.tables_scan_finished;
    // The decode stop verdict ORs: a stop on either side withholds, and
    // an unattempted shell (no verdict) stays neutral. Live-only growth
    // never sets it: observations are not scan findings.
    let stopped_before = existing.tables_decode_stopped;
    let incoming_stopped = incoming.tables_decode_stopped;
    let incoming_has_tables = !incoming.tables.is_empty();
    let incoming_has_static = incoming.tables.iter().any(|table| !table.live_return);
    // A purely live incoming (observations, no scan findings) never
    // re-opens finished-ness for unfinished-ness it cannot have.
    let incoming_pure_live = incoming_has_tables && !incoming_has_static;
    let mut appended_static = false;
    for export in incoming.exports.drain(..) {
        if !existing.exports.contains(&export) {
            existing.exports.push(export);
        }
    }
    // A link is bound to a (row, mapping) pair, not to a bare index: the
    // lowering below lands an incoming association on its destination row
    // only while that row still shows the incoming mapping's address. A
    // later incoming row can rewrite the destination within the same union;
    // the superseded mapping keeps its metadata as unlinked history (spec
    // §4). The address travels in this lowering type so the check cannot
    // be skipped by construction. A cap-dropped table lowers to no entry.
    #[derive(Clone, Copy)]
    struct LoweredTable {
        index: usize,
        address: u64,
    }
    let mut table_indices: Vec<Option<LoweredTable>> = Vec::new();
    let mut typed_live_tables = BTreeSet::new();
    let mut overflow = MergeOverflow::default();
    for (incoming_index, table) in incoming.tables.drain(..).enumerate() {
        let incoming_address = table.address;
        let typed_live = table.live_return
            && !table_has_only_opaque_interfaces(incoming_index, &incoming.interfaces);
        let incoming_is_static = !table.live_return;
        // Exact matches win over remaps: a fresh re-decode at an address
        // where an exact (address- and content-equal) row already sits
        // merges into that row — even when an older static row with the
        // same normalized content sits elsewhere. Rewriting the older row
        // onto the occupied address would shadow the exact match and leave
        // two rows at one address; the address-based fallback binder
        // refuses ambiguous addresses outright. The remap arm below runs
        // only when no exact row exists anywhere in the module.
        let index = existing
            .tables
            .iter()
            .position(|known| *known == table)
            .or_else(|| {
                existing
                    .tables
                    .iter()
                    .position(|known| same_table_redecode(known, &table))
            });
        table_indices.push(match index {
            Some(index) => {
                if typed_live
                    || (existing.tables[index].live_return
                        && !table_has_only_opaque_interfaces(index, &existing.interfaces))
                {
                    typed_live_tables.insert(index);
                    // Keep opaque metadata without revoking the
                    // independent typed getter's stronger name proof.
                    unlink_table_interfaces(&mut existing.interfaces, index, |interface| {
                        interface.name_class != "exact_standard"
                    });
                }
                existing.tables[index].live_return |= table.live_return;
                existing.tables[index].manifest_supported |= table.manifest_supported;
                // A same-table re-decode brings the fresher scan's
                // address: across a remap the retained address is
                // unmapped, and across a double mapping either address
                // reads the same table while the generation lives. A
                // changed address is exactly the remap match: full
                // equality already requires address equality, so any
                // other match moved.
                let remapped = existing.tables[index].address != table.address;
                existing.tables[index].address = table.address;
                // The extension proof is mapping evidence, not a monotonic
                // observation flag: across a remap the retained mapping's
                // tail verdict says nothing about the fresh mapping's
                // tail, so the union takes the fresh decode's verdict and
                // never carries proof the fresh decode lacks. A
                // same-address re-decode keeps the monotonic union: an
                // equal table is `PartialEq`-equal with or without the
                // flag, so a later full-extent decode whose first failure
                // refutes nothing cannot clear an earlier proof. Clearing
                // happens only by complete-scan replacement (the view's
                // modules are rebuilt outright), never by union. This
                // needs a writable table and lasts until that rescan.
                if remapped {
                    existing.tables[index].extension_impossible = table.extension_impossible;
                    // Address-bound associations drop on remap: the scan
                    // linked interfaces by absolute function-list pointer,
                    // so a retained linkage proves nothing about the fresh
                    // mapping's table. The records stay as unlinked
                    // history, coalesced; fresh associations arrive through
                    // the validated incoming map below.
                    unlink_table_interfaces(&mut existing.interfaces, index, |_| true);
                } else {
                    existing.tables[index].extension_impossible |= table.extension_impossible;
                }
                Some(LoweredTable {
                    index,
                    address: incoming_address,
                })
            }
            None => {
                if incoming_is_static {
                    if existing.tables.len() >= MAX_MERGED_TABLES_PER_MODULE {
                        // Past the cap a fresh speculative table drops and
                        // counts; a dropped static table still re-opens
                        // finished-ness (the union no longer spans the
                        // whole surface).
                        overflow.dropped = overflow.dropped.saturating_add(1);
                        appended_static = true;
                        None
                    } else {
                        appended_static = true;
                        existing.tables.push(table);
                        let index = existing.tables.len() - 1;
                        if typed_live {
                            typed_live_tables.insert(index);
                        }
                        Some(LoweredTable {
                            index,
                            address: incoming_address,
                        })
                    }
                } else if existing
                    .tables
                    .iter()
                    .filter(|known| known.live_return)
                    .count()
                    >= MAX_LIVE_TABLES_PER_MODULE
                {
                    // Past the live allowance a fresh live table drops
                    // and counts as live overflow (the caller marks live
                    // loss): proof admits past the speculative cap, but
                    // run-long live growth stays bounded too. A dropped
                    // live table is an observation, not a scan finding,
                    // so finished-ness stays as the live-only rule left it.
                    overflow.live_dropped = overflow.live_dropped.saturating_add(1);
                    None
                } else {
                    // A live table is proof, not speculation, so it
                    // appends past the speculative cap while the live
                    // allowance holds: dropping an observed return would
                    // lose real calls, and the observation already
                    // passed and can never be re-taken.
                    existing.tables.push(table);
                    let index = existing.tables.len() - 1;
                    if typed_live {
                        typed_live_tables.insert(index);
                    }
                    Some(LoweredTable {
                        index,
                        address: incoming_address,
                    })
                }
            }
        });
    }
    existing.tables_scan_finished =
        finished_before && (incoming_finished || incoming_pure_live) && !appended_static;
    existing.tables_decode_stopped = stopped_before || incoming_stopped;
    // RX evidence combines fail-closed: data seen on either side
    // counts, and either evaluated side unproven withholds
    // code-only; a never-read (`Unevaluated`) side is neutral
    // (identity), so a shell never clears or poisons the verdict.
    existing.rx_segment_proof = existing.rx_segment_proof.combine(incoming.rx_segment_proof);
    // RX examination ANDs like finished-ness: a range left unexamined on
    // either side withholds the claim, so a union never renders a gap
    // examined that one side could not prove.
    existing.rx_examined &= incoming.rx_examined;
    for mut interface in incoming.interfaces.drain(..) {
        // A dropped table has no merged index: the interface keeps its
        // row with no table link, like an out-of-range incoming index. A
        // surviving link lands only while its destination row still shows
        // the incoming mapping's address.
        interface.table = interface.table.and_then(|index| {
            table_indices
                .get(index)
                .copied()
                .flatten()
                .and_then(|lowered| {
                    existing
                        .tables
                        .get(lowered.index)
                        .filter(|row| row.address == lowered.address)
                        .map(|_| lowered.index)
                })
        });
        if interface.name_class != "exact_standard"
            && interface
                .table
                .is_some_and(|index| typed_live_tables.contains(&index))
        {
            interface.table = None;
        }
        if let Some(known) = existing.interfaces.iter_mut().find(|known| {
            known.index == interface.index
                && known.name_class == interface.name_class
                && known.flags == interface.flags
                && known.table == interface.table
        }) {
            if known.name_lossy.is_none() {
                known.name_lossy = interface.name_lossy;
            }
            if known.name_private.is_none() {
                known.name_private = interface.name_private;
            }
        } else {
            existing.interfaces.push(interface);
        }
    }
    overflow
}

/// Re-own carried rows under the reserved carrier, merge same-file
/// carriers, and retire redundant or proven-unmapped ones. `raw_modules`
/// is the assembled scan-input vec (carried-over plus refreshed plus
/// new, already merged); `removed` holds this tick's retired views, all
/// of whose surviving rows the caller kept for still-attached objects.
/// `live` holds the views that stay live past this tick (including the
/// just-admitted ones); `absence_proven` is true only while no live row
/// maps a carried file AND no unscanned successor could (see
/// [`Engine::carried_absence_proven`]). Coverage is by pinned object
/// (resolved through `pins`): a live row in another mount namespace
/// still covers the same canonical file.
///
/// Newly-carried rows always ride this tick (the exit transition still
/// reports the object); riding carriers drop once live rows preserve
/// everything they supply (redundant) or once proven unmapped (no live
/// cover and absence proven), so the object detaches with a removal
/// decision instead of riding forever on its own slots. A live row
/// that maps the file but preserves none of the carrier's table
/// targets keeps the carrier even when absence is otherwise proven:
/// dropping it would retire attached probes behind a live mapper.
///
/// Drops pace at [`CARRIED_RETIRE_PER_ASSEMBLY`]: carriers accumulate
/// while absence is unproven and would otherwise flush all at once
/// on the first complete, serviced walk. The rest ride and
/// re-evaluate next tick, so retirement converges over ticks instead
/// of bulk-dropping.
///
/// Returns the summed [`MergeOverflow`] of the carrier unions: the
/// caller routes it through [`Engine::absorb_merge_overflow`], so
/// live drops count on the live counter and mark live loss with the
/// named gap instead of folding silently into the heuristic count.
pub(super) fn normalize_carried_modules(
    raw_modules: &mut Vec<ScannedModule>,
    pins: &PinnedObjects,
    removed: &BTreeSet<ProcessViewId>,
    live: &BTreeSet<ProcessViewId>,
    absence_proven: bool,
) -> MergeOverflow {
    let mut newly_carried: BTreeSet<CarriedModuleKey> = BTreeSet::new();
    for raw in raw_modules.iter_mut() {
        if removed.contains(&raw.view) {
            raw.view = Engine::CARRIED_VIEW_ID;
            newly_carried.insert(CarriedModuleKey::of(raw));
        }
    }
    let mut carriers: Vec<ScannedModule> = raw_modules
        .extract_if(.., |module| module.view == Engine::CARRIED_VIEW_ID)
        .collect();
    if carriers.is_empty() {
        return MergeOverflow::default();
    }
    let mut total = MergeOverflow::default();
    let mut merged: Vec<ScannedModule> = Vec::with_capacity(carriers.len());
    for carrier in carriers.drain(..) {
        let overflow = merge_scanned_module(&mut merged, carrier);
        total.dropped = total.dropped.saturating_add(overflow.dropped);
        total.live_dropped = total.live_dropped.saturating_add(overflow.live_dropped);
    }
    let mut live_by_object: BTreeMap<PinnedObjectId, Vec<&ScannedModule>> = BTreeMap::new();
    for module in raw_modules
        .iter()
        .filter(|module| live.contains(&module.view))
    {
        if let Some(object) = pins.id_for_scanned(module, module.key, &module.path) {
            live_by_object.entry(object).or_default().push(module);
        }
    }
    let mut retired_this_assembly: usize = 0;
    merged.retain(|carrier| {
        if newly_carried.contains(&CarriedModuleKey::of(carrier)) {
            return true;
        }
        let Some(object) = pins.id_for_scanned(carrier, carrier.key, &carrier.path) else {
            // Unresolvable through these pins: no pin closes ride
            // this drop, so it paces nothing — keep unless absence
            // rules out every other mapper.
            return !absence_proven;
        };
        let drop = match live_by_object.get(&object) {
            // No live row maps the file: drop only on proven absence.
            None => absence_proven,
            // A live row maps the file: drop only when it preserves
            // everything the carrier still supplies.
            Some(rows) => carrier_covered_by_live(carrier, rows),
        };
        if !drop {
            return true;
        }
        // Paced retirement (INV-2): each drop closes its carrier-only
        // file at the commit swap, so at most one stride retires per
        // assembly; the rest ride and re-evaluate next tick.
        if retired_this_assembly >= CARRIED_RETIRE_PER_ASSEMBLY {
            return true;
        }
        retired_this_assembly = retired_this_assembly.saturating_add(1);
        false
    });
    raw_modules.extend(merged);
    total
}

impl Engine {
    /// Fresh tables the per-module merge cap dropped. Test-only: the
    /// harvest path names drops on the diagnostics channel in product.
    #[cfg(test)]
    pub(crate) fn merge_tables_dropped(&self) -> u64 {
        self.merge_tables_dropped
    }

    /// Fresh live tables the per-module live allowance dropped.
    #[cfg(test)]
    pub(crate) fn merge_live_tables_dropped(&self) -> u64 {
        self.merge_live_tables_dropped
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
        self.merge_tables_dropped = self.merge_tables_dropped.saturating_add(overflow.dropped);
        if overflow.live_dropped > 0 {
            self.merge_live_tables_dropped = self
                .merge_live_tables_dropped
                .saturating_add(overflow.live_dropped);
            self.mark_live_loss(MERGE_LIVE_OVERFLOW_SUBJECT, &merge_live_overflow_reason());
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: live table merge dropped {} live tables past the per-module live allowance ({} total)",
                    overflow.live_dropped, self.merge_live_tables_dropped,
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
    pub(super) fn carried_absence_proven(&self) -> bool {
        self.last_scope_walk_complete
            && self.newcomer_first_seen.is_empty()
            && self.refresh_queue.is_empty()
            && self.held_back.is_empty()
            && self.views.len() < self.max_scan_pids
            && !self.last_selection_deferred_any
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
        if !self.carrier_reclaim_pending.is_empty() {
            return true;
        }
        // O(1) key first: with no carriers the answer is false without
        // consulting the cache at all.
        if !self
            .modules
            .iter()
            .any(|module| module.scanned.view == Self::CARRIED_VIEW_ID)
        {
            return false;
        }
        let key = CarriedDropCache {
            verdict: false,
            walk_complete: self.last_scope_walk_complete,
            marks_empty: self.newcomer_first_seen.is_empty(),
            refresh_empty: self.refresh_queue.is_empty(),
            held_back_empty: self.held_back.is_empty(),
            spare_capacity: self.views.len() < self.max_scan_pids,
            selection_deferred: self.last_selection_deferred_any,
            modules_len: self.modules.len(),
            views_len: self.views.len(),
        };
        if let Some(cached) = self.carried_drop_cache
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
                self.carried_drop_cache_hits_for_test =
                    self.carried_drop_cache_hits_for_test.saturating_add(1);
            }
            return cached.verdict;
        }
        #[cfg(test)]
        {
            self.carried_drop_computations_for_test =
                self.carried_drop_computations_for_test.saturating_add(1);
        }
        let live: BTreeSet<ProcessViewId> = self.views.iter().map(ProcessView::id).collect();
        let mut live_by_object: BTreeMap<PinnedObjectId, Vec<&ScannedModule>> = BTreeMap::new();
        for module in self
            .modules
            .iter()
            .filter(|module| live.contains(&module.scanned.view))
        {
            live_by_object
                .entry(module.object)
                .or_default()
                .push(&module.scanned);
        }
        let absence_proven = self.carried_absence_proven();
        let verdict = self
            .modules
            .iter()
            .filter(|module| module.scanned.view == Self::CARRIED_VIEW_ID)
            .any(|module| match live_by_object.get(&module.object) {
                None => absence_proven,
                Some(rows) => carrier_covered_by_live(&module.scanned, rows),
            });
        self.carried_drop_cache = Some(CarriedDropCache { verdict, ..key });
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
        if pre_carriers.is_empty() && self.carrier_reclaim_pending.is_empty() {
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
            self.selection_claims
                .keys()
                .flat_map(|key| [key.hook_owner, key.selected_object]),
        );
        selection_referenced.extend(self.selection_tables.values().map(|fact| fact.object));
        selection_referenced.extend(
            self.selection_bindings
                .values()
                .map(|binding| binding.object),
        );
        let manifest_referenced: BTreeSet<PinnedObjectId> = self
            .counters
            .manifest_fallbacks
            .iter()
            .map(|fallback| fallback.replacement)
            .collect();
        // Rollover first (older losses drain before new ones), then
        // this rebuild's newly rowless carriers, each in id order.
        let mut candidates: Vec<PinnedObjectId> = Vec::new();
        candidates.extend(self.carrier_reclaim_pending.iter().copied());
        candidates.extend(
            pre_carriers
                .iter()
                .copied()
                .filter(|id| !self.carrier_reclaim_pending.contains(id)),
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
            if self.prearm.watches().contains_key(&id) {
                continue;
            }
            if self
                .prearm_witness
                .as_ref()
                .is_some_and(|witness| witness.contains_key(&id))
            {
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
                    self.carrier_pins_reclaimed_for_test =
                        self.carrier_pins_reclaimed_for_test.saturating_add(1);
                }
            }
            // A failed removal holds nothing (the entry is already
            // gone, e.g. a rollover id from a discarded candidate):
            // it drops here instead of rolling over again.
        }
        self.carrier_reclaim_pending = rolled;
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
    pub(crate) const CARRIED_VIEW_ID: ProcessViewId = ProcessViewId(u32::MAX - 2);
}

impl CarriedModuleKey {
    fn of(module: &ScannedModule) -> Self {
        Self {
            mount_namespace: module.mount_namespace,
            key: module.key,
            path: module.path.clone(),
            pre_copy_up: module.pre_copy_up,
        }
    }
}

/// Carrier rows one assembly retires: at most one stride, however
/// many accumulated while absence was unproven. Each drop closes its
/// carrier-only file at the commit swap (INV-2: closes are slow
/// work), so the bound keeps closes per assembly to one stride; the
/// rest ride and re-evaluate next tick.
pub(super) const CARRIED_RETIRE_PER_ASSEMBLY: usize = GRAPH_STRIDE;

/// Speculative tables kept per module by `merge_scanned_module`. A
/// provider file holds a legacy function list plus a handful of
/// versioned interface tables (single digits); 64 is far above any
/// legitimate surface while bounding run-long union growth (the
/// run-learned store already caps modules, not tables per module).
/// Past it, fresh heuristic tables drop and count instead of appending;
/// live-returned tables are proof (an observed export return), never
/// speculation, so they admit past this cap — up to
/// `MAX_LIVE_TABLES_PER_MODULE` live tables per module, past which
/// fresh live tables drop counted with live loss (never silent).
pub(super) const MAX_MERGED_TABLES_PER_MODULE: usize = 64;

/// Live-returned tables kept per module by `merge_scanned_module`,
/// the proof allowance beside the speculative cap above. Realistic
/// runs carry ~1 live table per module (the observed export return);
/// 64 mirrors the speculative cap so no realistic run ever touches
/// it, while a provider returning a fresh heap table per call (or an
/// ASLR-churned address per observation, which dedup never folds)
/// still stays bounded: 64 live tables of ~10 KiB each worst case
/// per module, with counted, named overflow past it.
pub(super) const MAX_LIVE_TABLES_PER_MODULE: usize = 64;

/// Named overflow for live tables dropped past
/// `MAX_LIVE_TABLES_PER_MODULE`: the capture reads PARTIAL with this
/// gap instead of silently losing the observed return's calls.
pub(super) const MERGE_LIVE_OVERFLOW_SUBJECT: &str = "live table merge";

/// The overflow reason, built from the live allowance so a future
/// ceiling change cannot lie in output.
pub(super) fn merge_live_overflow_reason() -> String {
    merge_live_overflow_reason_for(MAX_LIVE_TABLES_PER_MODULE)
}

/// Same-table re-decode across scans: two static instances with the
/// same file offset (the table's identity — runtime addresses are
/// generation-local and never identify a table across remaps), same
/// version, walk and decoded content. A re-decode unions with the
/// retained instance (the fresher scan's address wins); only genuinely
/// new tables (a new offset, new content, or an unprovable offset)
/// stay rivals. Live instances never match here — a live observation
/// twins with (not into) a static instance at another address, as
/// before. Without this, a re-decode through changed map entries
/// twins one static table, defeats the exactly-one-static-table legs,
/// drops every descriptor, and churns the capture through a replace +
/// async-retire coverage hole (Mode-B single-row loss).
pub(super) fn same_table_redecode(known: &ScannedTable, incoming: &ScannedTable) -> bool {
    !known.live_return
        && !incoming.live_return
        && known.file_offset.is_some()
        && known.file_offset == incoming.file_offset
        && known.version == incoming.version
        && known.walk == incoming.walk
        && known.entries == incoming.entries
        && known.null_entries == incoming.null_entries
        && known.unpinned == incoming.unpinned
}

/// Unlink the selected associations bound to `index`, coalescing each
/// invalidated record with an equivalent unlinked record under the same
/// dedup key the merge interns by (`index`, `name_class`, `flags`,
/// `table`): repeated remaps keep one history row per distinct metadata,
/// never one per remap (spec §6). Names merge into the survivor. Both
/// unlink arms (remap rewrite, typed-live opaque yield) share this one
/// helper so neither can accumulate duplicates behind the other.
pub(super) fn unlink_table_interfaces(
    interfaces: &mut Vec<ScannedInterface>,
    index: usize,
    selected: impl Fn(&ScannedInterface) -> bool,
) {
    let mut doomed = Vec::new();
    for (position, interface) in interfaces.iter().enumerate() {
        if interface.table == Some(index) && selected(interface) {
            doomed.push(position);
        }
    }
    for position in doomed.into_iter().rev() {
        let unlinked = ScannedInterface {
            table: None,
            ..interfaces[position].clone()
        };
        let survivor = interfaces.iter().enumerate().position(|(kept, known)| {
            kept != position
                && known.index == unlinked.index
                && known.name_class == unlinked.name_class
                && known.flags == unlinked.flags
                && known.table.is_none()
        });
        if let Some(kept) = survivor {
            let known = &mut interfaces[kept];
            if known.name_lossy.is_none() {
                known.name_lossy.clone_from(&unlinked.name_lossy);
            }
            if known.name_private.is_none() {
                known.name_private.clone_from(&unlinked.name_private);
            }
            interfaces.remove(position);
        } else {
            interfaces[position].table = None;
        }
    }
}

/// Whether these live rows for one pinned object preserve everything a
/// riding carrier still supplies: every export, every table entry and
/// NULL hole, and every interface, with at least the carrier's
/// live-return, manifest and extension-impossible evidence per table.
/// Identity alone never
/// retires a carrier —
/// an exports-only or truncated rescan of the same file must not drop
/// the probes only the carrier decodes. Entry comparison is by stable
/// file offsets (never generation-local addresses). Interface links are
/// row-local indices, so coverage resolves each linked interface
/// against its owning row's table: a carrier interface linked to table
/// A is covered only by a live interface with the same index, name,
/// flags and private name whose own linked table covers A (same
/// stable offset and at least A's evidence — identical content at a
/// different offset is a different table). A live interface linked
/// to a different table never covers: retiring on a redirected link
/// would drop the carrier's only witness for A while both tables'
/// raw entry sets remain. A dangling carrier link (or a live link
/// that dangles) fails closed and keeps the carrier.
pub(super) fn carrier_covered_by_live(carrier: &ScannedModule, live: &[&ScannedModule]) -> bool {
    if !carrier
        .exports
        .iter()
        .all(|export| live.iter().any(|module| module.exports.contains(export)))
    {
        return false;
    }
    if !carrier.interfaces.iter().all(|interface| {
        let carrier_table = match interface.table {
            None => None,
            Some(index) => match carrier.tables.get(index) {
                Some(table) => Some(table),
                // A dangling carrier link names no table: nothing covers it.
                None => return false,
            },
        };
        live.iter().any(|module| {
            module.interfaces.iter().any(|candidate| {
                if candidate.index != interface.index
                    || candidate.name_class != interface.name_class
                    || candidate.flags != interface.flags
                    || candidate.name_private != interface.name_private
                {
                    return false;
                }
                match (carrier_table, candidate.table) {
                    // An unlinked carrier interface needs presence only.
                    (None, _) => true,
                    // A linked carrier interface needs a linked cover.
                    (Some(_), None) => false,
                    (Some(wanted), Some(index)) => match module.tables.get(index) {
                        Some(candidate_table) => {
                            live_table_covers_carrier_table(candidate_table, wanted)
                        }
                        // A dangling live link covers nothing.
                        None => false,
                    },
                }
            })
        })
    }) {
        return false;
    }
    carrier.tables.iter().all(|table| {
        live.iter()
            .flat_map(|module| &module.tables)
            .any(|candidate| live_table_covers_carrier_table(candidate, table))
    })
}
