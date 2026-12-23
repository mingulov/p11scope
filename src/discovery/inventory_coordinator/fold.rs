//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

#[path = "fold/edges.rs"]
mod edges;
#[path = "fold/retirement.rs"]
mod retirement;

pub(in crate::discovery::engine::inventory_coordinator) use self::edges::*;

owned_state! {
    /// Exited callers on their way into the counted aggregate.
    pub(crate) struct CallerFold {
        /// Departed-identity count-map entries rebuilt outside the shared
        /// stop stride (test count): the paced derivation leaves this at
        /// zero — every per-caller count lands inside the stop-paced edge
        /// and instance scans, with no second pass over the touched map.
        #[cfg(test)]
        fold_identity_unpaced_writes: std::cell::Cell<u64>,
        /// Declared-layer matcher visits at the fold-planning call site
        /// (test count): every declaration, stat, comparison and ordered
        /// visit the coordinator's stride callback observes.
        #[cfg(test)]
        forwarding_match_visits: std::cell::Cell<u64>,
        /// Caller rows a published presentation has rendered; retirement of
        /// a proven-exited row waits until it has appeared at least once.
        rendered_callers: BTreeSet<CallerId>,
        /// Released pidfd custody awaiting its close: folds hand their
        /// pins here instead of dropping them, and the paced drain
        /// closes them one per stop check, at most one stride per fold
        /// credit (D5). A stop or a spent budget defers the remainder
        /// under coordinator custody for the next pass; the drain closes
        /// at least what each pass's folds release, so steady state piles
        /// nothing up. The terminal path
        /// moves the queue out before the drop (see
        /// [`Self::drain_pending_closes_for_exit`]), so a latched stop
        /// never leaves it to the teardown batch.
        pending_close_queue: Vec<Arc<PidPin>>,
        /// Proven-exited caller rows retired into the counted aggregate
        /// (monotonic, saturating).
        retired_caller_rows: u64,
        /// Of those, rows that folded attributed calls (edges with
        /// entries or semantic claims). Each caller counts once no
        /// matter how many modules its edges folded into.
        retired_with_calls: u64,
        /// Retirements already staged in the registry (H6 slice 2): held
        /// handoffs report the old incarnation at mint and again at commit;
        /// the second report binds owners without restaging the retirement.
        /// One entry per retired caller at most, never cleared.
        staged_retirements: BTreeSet<CallerId>,
    }
}

impl CallerFold {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(test)]
            fold_identity_unpaced_writes: std::cell::Cell::new(0),
            #[cfg(test)]
            forwarding_match_visits: std::cell::Cell::new(0),
            rendered_callers: BTreeSet::new(),
            pending_close_queue: Vec::new(),
            retired_caller_rows: 0,
            retired_with_calls: 0,
            staged_retirements: BTreeSet::new(),
        }
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> crate::memory_counters::CounterRow {
        use crate::memory_counters::*;
        use std::mem::size_of;
        counter_row(
            self.rendered_callers.len(),
            size_of::<CallerId>(),
            HEAP_MAP_ENTRY,
        )
    }
}

/// Per-call departed-fold indexes: instance owners, edges with claimed
/// instance children, forwarding-layer modules, per-caller edge layer
/// flags, per-caller departed-identity units, and the terminal subset
/// modules. Built lazily on the first foldable caller.
pub(super) struct FoldContext {
    instances_by_caller: HashMap<CallerId, Vec<RegistryInstanceId>>,
    claimed_children: BTreeSet<(CallerId, ModuleId)>,
    forwarding: BTreeSet<ModuleId>,
    edge_flags: HashMap<CallerId, (bool, bool)>,
    /// One admission unit per departed-identity write: each caller's
    /// distinct touched-module count, derived inside the same
    /// stop-paced edge and instance planning the other indexes ride,
    /// so the reservation covers the first-touch inserts with no
    /// extra scan.
    identity_units: HashMap<CallerId, usize>,
    subset_modules: Option<BTreeSet<ModuleId>>,
}

/// Callers folded per retire call: burst retirement drains over
/// passes instead of delaying one publication, and the remainder
/// resumes next pass without a re-note. One credit folds one caller
/// plus up to [`FOLD_PLAN_STRIDE`] of its member units (cookies,
/// pairs, edges, instances, summaries, pidfd custody, one unit per
/// touched module's departed identity); a high-fanout caller spends
/// one extra credit per further stride, so member work paces the
/// call instead of riding free. A caller costlier than a whole
/// window never folds: no window can reserve it, so it remains in
/// inventory, unfolded, with its evidence kept, under the counted
/// [`FOLD_DEFERRED_OVERSIZED_SUBJECT`] gap, and retries every pass
/// while fitting siblings fold around it.
const FOLD_CALLERS_PER_PUBLICATION: usize = 1024;

/// Planning units between stop checks in one retire call: the
/// INV-2 stride. Every planning scan counts its examined units
/// through one shared cursor and aborts when the stop source asks,
/// so a stop lands within one stride instead of past whole-table
/// scans. Planning is pure (indexes rebuild next pass) and the
/// atomic commit folds every member at once, so an abort only defers
/// work. The streaming wrapper paces its terminal certification
/// against the same stride.
pub(crate) const FOLD_PLAN_STRIDE: u64 = scopekit_credit::STRIDE as u64;

/// What one caller's fold removed: whether it carried attributed
/// calls plus the folded row keys (the seam drops their stream
/// digests so the emitters stay bounded by live rows).
#[derive(Default)]
pub(super) struct FoldedCaller {
    with_calls: bool,
    pub(super) edges: Vec<(CallerId, ModuleId)>,
    pub(super) instances: Vec<RegistryInstanceId>,
}

/// One retirement pass's result: how many rows retired plus every
/// folded row key.
#[derive(Default)]
pub(crate) struct FoldReceipt {
    pub retired: u64,
    pub folded_edges: Vec<(CallerId, ModuleId)>,
    pub folded_instances: Vec<RegistryInstanceId>,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Count one declared-layer matcher visit at the fold-planning
    /// call site; test builds only.
    fn count_forwarding_match_visit(&self) {
        #[cfg(test)]
        {
            self.fold
                .forwarding_match_visits
                .set(self.fold.forwarding_match_visits.get().saturating_add(1));
        }
    }

    /// Record caller rows that a presentation has rendered. Retirement is
    /// only allowed after this, so a row still shown keeps its facts.
    /// Tests-only: production commits the certified set wholesale (see
    /// [`Self::set_rendered_callers`]).
    #[cfg(test)]
    pub(crate) fn note_rendered_callers(&mut self, ids: &[CallerId]) {
        self.fold.rendered_callers.extend(ids.iter().copied());
    }

    /// Queue one pin for the paced close drain (test seam for the
    /// terminal-drain twins).
    #[cfg(test)]
    pub(crate) fn queue_close_for_test(&mut self, pin: Arc<PidPin>) {
        self.fold.pending_close_queue.push(pin);
    }

    /// Test-only: departed-identity count-map entries rebuilt outside
    /// the shared stop stride.
    #[cfg(test)]
    pub(crate) fn fold_identity_unpaced_writes_for_test(&self) -> u64 {
        self.fold.fold_identity_unpaced_writes.get()
    }

    /// Test-only: declared-layer matcher visits at the fold-planning
    /// call site.
    #[cfg(test)]
    pub(crate) fn forwarding_match_visits_for_test(&self) -> u64 {
        self.fold.forwarding_match_visits.get()
    }

    /// Test-only: caller rows currently carried for retirement.
    #[cfg(test)]
    pub(crate) fn rendered_len_for_test(&self) -> usize {
        self.fold.rendered_callers.len()
    }

    /// Replace the carried rows with the freshly certified set. A
    /// credit-deferred row's old membership must not authorize its
    /// fold once its terminal payload changed while a revision waits
    /// in the stream FIFO (the post-fold forget would erase the
    /// digest and the queued update together). The streaming wrapper
    /// stages the set locally through the shared stride and commits
    /// it here wholesale once it is complete; rows that stay eligible
    /// are re-noted every pass, so replacing them only defers them
    /// until their revision lands.
    pub(crate) fn set_rendered_callers(&mut self, certified: BTreeSet<CallerId>) {
        self.fold.rendered_callers = certified;
    }

    /// Retire rendered caller rows whose process is proven ended into the
    /// counted aggregates. A row referenced by a pending row, an owner,
    /// a handoff, a pending binder row or the capture target keeps its
    /// facts; edges, instances, pairs and recoveries fold instead
    /// (counts, breakdowns and identities survive in the departed
    /// aggregate, staged absolutes in the dropped-pair machinery) and
    /// gaps keep naming the folded caller by label. `subset` is the
    /// seated lane's attested subset, if any: folded callers'
    /// Joint-terminal contributions evaluate under it (it never
    /// changes afterwards). Binder and pair tables scan once per call,
    /// never once per caller; the call folds at most
    /// [`FOLD_CALLERS_PER_PUBLICATION`] rows, stops promptly on stop,
    /// and leaves whatever it did not reach carried, so the remainder
    /// resumes next pass without a re-note. Returns how many rows
    /// retired and what folded.
    ///
    /// Bounded work: the entry gate runs before any planning, every
    /// planning scan counts its units through one shared
    /// [`FOLD_PLAN_STRIDE`] cursor and aborts on stop (planning is
    /// pure, so the next pass rebuilds it), and a fresh stop check
    /// runs where the pure plan meets the first mutation. Rows
    /// leave the carry as decided — folded, vetoed, deferred or
    /// simply not a candidate — so an abort keeps the unprocessed
    /// suffix carried without rebuilding it. Each fold reserves its
    /// charge before it runs — one credit plus one per further member
    /// stride, counting one unit per touched module's departed
    /// identity alongside the member units — and a caller that does
    /// not fit the remaining credits waits for a fresh window. A
    /// caller costlier than a whole window never folds: no window can
    /// reserve it, so it remains in inventory, unfolded, with its
    /// evidence kept, under the counted
    /// [`FOLD_DEFERRED_OVERSIZED_SUBJECT`] gap, while fitting callers
    /// still fold atomically. Released pidfd custody joins a bounded
    /// close queue serviced one pin per stop check; a stop defers the
    /// remainder under coordinator custody. The stop query covers the
    /// local flag and the wired operator counter alike.
    pub(crate) fn retire_rendered_callers(
        &mut self,
        now_ns: u64,
        subset: Option<&AttestedSubset>,
    ) -> FoldReceipt {
        let query = self.stop_query();
        self.retire_rendered_callers_with_stop(now_ns, subset, query.as_ref())
    }

    /// [`Self::retire_rendered_callers`] with an explicit stop query:
    /// tests pin mid-stride aborts with a counting one. The plain
    /// entry builds the live query from the wired sources itself.
    pub(crate) fn retire_rendered_callers_with_stop(
        &mut self,
        now_ns: u64,
        subset: Option<&AttestedSubset>,
        stop: &dyn Fn() -> bool,
    ) -> FoldReceipt {
        // The entry gate runs before any planning — and before the
        // close drain: a stopped retirement plans nothing, folds
        // nothing, closes nothing, and leaves the carry intact for
        // the resume.
        if stop() {
            return FoldReceipt::default();
        }
        // Keymeta Task 7 (spec §17.5, INV-2): retire one bounded
        // slice of queued departed-INFO rows per call — even when
        // nothing new rendered — so a single caller can never stall
        // a pass. Folds complete over subsequent calls. Past the
        // stop gate above: a stopped retirement folds nothing.
        self.info
            .join_mut()
            .fold_step(crate::inventory_provider_info::INFO_FOLD_ROWS_PER_CALL);
        if self.fold.rendered_callers.is_empty() {
            // No rows wait, but a stopped or credit-bounded drain may
            // have left closes queued: service one credit while quiet.
            self.drain_close_queue(stop, 0);
            return FoldReceipt::default();
        }
        // Released pidfd custody joins the bounded close queue: every
        // return path below converges on the paced drain, so no
        // last-owner close runs inside a fold credit and no release
        // strands on an abort.
        let mut handoff: Vec<Arc<PidPin>> = Vec::new();
        let mut spent = 0;
        let receipt = self.retire_inner(now_ns, subset, stop, &mut handoff, &mut spent);
        self.fold.pending_close_queue.append(&mut handoff);
        self.drain_close_queue(stop, spent);
        receipt
    }

    /// One retirement pass under an explicit stop query, with
    /// released pidfd custody handed out for the caller's drain.
    pub(super) fn retire_inner(
        &mut self,
        now_ns: u64,
        subset: Option<&AttestedSubset>,
        stop: &dyn Fn() -> bool,
        handoff: &mut Vec<Arc<PidPin>>,
        spent: &mut usize,
    ) -> FoldReceipt {
        let mut stride = scopekit_credit::Stride::new();
        // One referenced-caller set per call, not one scan per candidate:
        // steady state can render the whole caller budget every pass.
        // The scan is pure: an abort leaves the carry untouched.
        let Some(referenced) = self.referenced_callers(|| stride.unit(stop)) else {
            return FoldReceipt::default();
        };
        // Phase 1: fold candidates through the cheap per-row checks.
        // The carry stays in place while the snapshot scans: an abort
        // returns with every row still carried, and rows the pass
        // decides leave the set as decided — the unprocessed suffix
        // is never rebuilt, it is simply never taken.
        let mut rendered = Vec::new();
        for id in self.fold.rendered_callers.iter().copied() {
            if stride.unit(stop) {
                return FoldReceipt::default();
            }
            rendered.push(id);
        }
        let mut candidates = Vec::new();
        let mut drops = Vec::new();
        for id in rendered {
            if stride.unit(stop) {
                return FoldReceipt::default();
            }
            let Some(record) = self.adapter.record(id) else {
                drops.push(id);
                continue;
            };
            if !record.retired
                || !matches!(
                    record.lifecycle,
                    CallerLifecycle::Exited | CallerLifecycle::ExecRetired
                )
            {
                drops.push(id);
                continue;
            }
            if referenced.contains(&id) {
                drops.push(id);
                continue;
            }
            candidates.push((id, record.clone()));
        }
        // Missing, live and referenced rows drop here and re-note from
        // the view next pass, as before. Each removal counts through
        // the shared stride: an abort keeps the unreached drops
        // carried, and the next pass re-derives them from scratch, so
        // a partial removal only defers cleanup.
        for id in drops {
            if stride.unit(stop) {
                return FoldReceipt::default();
            }
            self.fold.rendered_callers.remove(&id);
        }
        // Phase 2: the release plan, member sizes and fold indexes,
        // built once when candidates exist (skipped when empty: most
        // passes retire nothing and must not scan). Pure: an abort
        // discards them and every row stays carried for the rebuild.
        let mut release = None;
        let mut sizes = None;
        let mut folded: Option<FoldContext> = None;
        let mut pairs: Option<PairFoldWork> = None;
        if !candidates.is_empty() {
            let Some(plan) = self.binder.plan_retired_release(|| stride.unit(stop)) else {
                return FoldReceipt::default();
            };
            let Some(member_sizes) = self.fold_member_sizes(|| stride.unit(stop)) else {
                return FoldReceipt::default();
            };
            let Some(ctx) = self.fold_context(subset, &member_sizes, || stride.unit(stop)) else {
                return FoldReceipt::default();
            };
            let Some(work) = self.pair_fold_work(|| stride.unit(stop)) else {
                return FoldReceipt::default();
            };
            release = Some(plan);
            sizes = Some(member_sizes);
            folded = Some(ctx);
            pairs = Some(work);
        }
        let mut receipt = FoldReceipt::default();
        let mut credits = FOLD_CALLERS_PER_PUBLICATION;
        // Phase 3: folds with bounded credits and stop checks. Vetoed
        // rows drop (the view re-notes them); stop and credit breaks
        // leave the unreached remainder carried for the next pass.
        let rest = candidates.into_iter();
        for (id, record) in rest {
            // A sealed semantic gap still awaiting its finalizer pins
            // the row; the fold defers and the next pass retries. This
            // pure check runs before any clearing, so a deferred row
            // keeps all of its evidence.
            if !self.semantic_bindings.foldable(id) {
                self.fold.rendered_callers.remove(&id);
                continue;
            }
            // The stop and credit gate stays pure: a waiting row
            // keeps its binder evidence until its own fold runs, so
            // this check precedes the clearing below.
            if stop() || credits == 0 {
                break;
            }
            // A pending binder row still needs its incarnation snapshot;
            // keep the record until that row decides.
            let plan = release.as_ref().expect("a candidate implies a plan");
            if plan.vetoes(id) {
                self.fold.rendered_callers.remove(&id);
                continue;
            }
            // A staged disposal in flight vetoes callers that own
            // instances: their folds would mutate the association
            // fallback under the disposal's budgeted cursors (chain
            // corruption) and drop its preserved reducer (silent row
            // loss). The row stays carried (nothing here removes it)
            // under a counted gap and retries after the disposal;
            // siblings still fold around it. Callers without instances
            // fold normally (their folds touch no fallback state).
            if self.registry.staged_disposal_pending()
                && folded.as_ref().is_some_and(|ctx| {
                    ctx.instances_by_caller
                        .get(&id)
                        .is_some_and(|v| !v.is_empty())
                })
            {
                self.registry.record_gap(RegistryGap {
                    caller: Some(id),
                    module: None,
                    pid: None,
                    subject: crate::discovery::caller_registry::instance_input::FOLD_DEFERRED_DISPOSAL_SUBJECT
                        .into(),
                    reason: crate::discovery::caller_registry::instance_input::FOLD_DEFERRED_DISPOSAL_REASON
                        .into(),
                    budget: None,
                    units: None,
                });
                continue;
            }
            // Charge the member work before running it: the pre-indexed
            // sizes make this O(1) lookups — no range scans run here —
            // covering cookies, pair targets and recoveries, edges,
            // instances, summaries, pidfd custody and one unit per
            // touched module's departed identity. A caller that does
            // not fit the remaining credits waits for a fresh window
            // instead of spending work it was never granted; a caller
            // costlier than a whole window remains in inventory,
            // unfolded, under its counted gap instead of folding
            // alone past the budget, so no row starves and no pass
            // runs unbounded work.
            let pairs_ref = pairs.as_ref().expect("indexes build before the loop");
            let ctx_ref = folded.as_ref().expect("indexes build before the loop");
            let sizes_ref = sizes.as_ref().expect("indexes build before the loop");
            let units = plan
                .owned_len(id)
                .saturating_add(pairs_ref.targets.get(&id).map_or(0, Vec::len))
                .saturating_add(pairs_ref.recoveries.get(&id).map_or(0, Vec::len))
                .saturating_add(sizes_ref.edges.get(&id).map_or(0, Vec::len))
                .saturating_add(ctx_ref.instances_by_caller.get(&id).map_or(0, Vec::len))
                .saturating_add(sizes_ref.summaries.get(&id).map_or(0, Vec::len))
                .saturating_add(self.semantic_bindings.fold_pin_count(id))
                .saturating_add(ctx_ref.identity_units.get(&id).copied().unwrap_or(0));
            let cost = 1usize.saturating_add(units / FOLD_PLAN_STRIDE as usize);
            if cost > FOLD_CALLERS_PER_PUBLICATION {
                // No window can reserve this caller, so it never folds:
                // it remains in inventory, unfolded, with its evidence
                // kept, under a counted named gap, and retries every
                // pass. The row stays carried (nothing here removes
                // it) and siblings still fold around it.
                // Evidence kept, nothing missed: a typed note, never
                // a loss row.
                self.registry.record_note(
                    RegistryGap {
                        caller: Some(id),
                        module: None,
                        pid: None,
                        subject: FOLD_DEFERRED_OVERSIZED_SUBJECT.into(),
                        reason: FOLD_DEFERRED_OVERSIZED_REASON.into(),
                        budget: None,
                        units: None,
                    },
                    crate::discovery::caller_registry::NoteKind::FoldDeferredOversized,
                );
                continue;
            }
            if cost > credits {
                break;
            }
            // The fresh stop check where the pure plan meets the first
            // mutation: sizing is O(1) lookups now, so this runs
            // immediately before the commit, and the reservation below
            // precedes the work it pays for.
            if stop() {
                break;
            }
            credits = credits.saturating_sub(cost);
            if !self.binder.apply_retired_release(plan, id) {
                self.fold.rendered_callers.remove(&id);
                continue;
            }
            let folded_caller = self.fold_caller_rendered_state(
                id,
                &record,
                folded.as_ref(),
                pairs.as_mut(),
                sizes.as_ref(),
                now_ns,
            );
            // The row is decided: it leaves the carry whether the
            // adapter still held it or not, as before.
            self.fold.rendered_callers.remove(&id);
            if self.adapter.forget_caller(id) {
                self.admission.forget_caller(id);
                self.semantic_bindings.release_folded_caller(id, handoff);
                self.pairs.forget_folded_caller(id);
                if let Some(metadata) = self.caller_metadata.as_mut() {
                    metadata.forget(id);
                }
                self.registry.keep_pid_of_folded_caller(id, record.pid);
                self.registry.compact_folded_caller(id);
                self.leader_exit.caller_folded(id);
                self.fold.staged_retirements.remove(&id);
                self.fold.retired_caller_rows = self.fold.retired_caller_rows.saturating_add(1);
                if folded_caller.with_calls {
                    self.fold.retired_with_calls = self.fold.retired_with_calls.saturating_add(1);
                }
                receipt.retired += 1;
                receipt.folded_edges.extend(folded_caller.edges);
                receipt.folded_instances.extend(folded_caller.instances);
            }
        }
        // The credits this call's folds spent pay the close drain.
        *spent = FOLD_CALLERS_PER_PUBLICATION.saturating_sub(credits);
        // Every forgotten row releases its pid's incarnation counter;
        // the map then tracks only retained rows (bounded by the caller
        // budget), never every pid the capture ever met. The prune is
        // all-or-nothing: an abort skips it and the receipt stands.
        self.adapter.prune_incarnations(|| stride.unit(stop));
        receipt
    }

    /// Caller rows retired into the counted aggregates with attributed
    /// calls (folded edges with entries or claims, counted once per
    /// caller no matter how many modules its edges folded into).
    pub(crate) fn retired_with_calls(&self) -> u64 {
        self.fold.retired_with_calls
    }

    /// Per-call fold indexes, built lazily on the first foldable
    /// caller: instance owners (no per-candidate scan), edges with
    /// claimed instance children (for edge labels), forwarding-layer
    /// modules (for the entries split), per-caller edge layer flags
    /// (so the commits fold from the member index without re-scanning
    /// edges), and the terminal subset modules (for carried
    /// Joint-terminal contributions, when a lane is seated). Counts
    /// every examined row through `unit` and aborts (`None`) when it
    /// asks; the index is pure, so the caller requeues and rebuilds.
    /// The forwarding match counts its stats as I/O units and its
    /// comparisons as scan units through the same cursor, and stays
    /// empty without scanning when nothing is declared.
    pub(super) fn fold_context(
        &self,
        subset: Option<&AttestedSubset>,
        sizes: &MemberSizes,
        mut unit: impl FnMut() -> bool,
    ) -> Option<FoldContext> {
        let mut instances_by_caller: HashMap<CallerId, Vec<RegistryInstanceId>> = HashMap::new();
        // Distinct touched modules per caller, for the one-unit
        // departed-identity charge: the first touch of a caller/module
        // pair reserves its unit here, inside these same stop-paced
        // scans, with no extra pass and no extra stop polling.
        let mut touched: HashMap<CallerId, BTreeSet<ModuleId>> = HashMap::new();
        let mut identity_units: HashMap<CallerId, usize> = HashMap::new();
        for record in self.registry.instances() {
            instances_by_caller
                .entry(record.caller)
                .or_default()
                .push(record.id);
            if touched
                .entry(record.caller)
                .or_default()
                .insert(record.module)
            {
                identity_units
                    .entry(record.caller)
                    .and_modify(|count| *count = count.saturating_add(1))
                    .or_insert(1);
            }
            if unit() {
                return None;
            }
        }
        let mut claimed_children: BTreeSet<(CallerId, ModuleId)> = BTreeSet::new();
        for row in self.registry.instance_semantic_edges() {
            if row
                .semantics
                .as_ref()
                .is_some_and(crate::semantics_edge::EdgeSemantics::has_claims)
            {
                claimed_children.insert((row.caller, row.module));
            }
            if unit() {
                return None;
            }
        }
        let mut module_keys: Vec<(ModuleId, String, (u64, u64), u64)> = Vec::new();
        for module in self.registry.modules() {
            let (major, minor, ino) = match &module.key {
                ModuleKey::Physical {
                    dev_major,
                    dev_minor,
                    ino,
                    ..
                } => (*dev_major, *dev_minor, *ino),
                ModuleKey::Unidentified { .. } => (0, 0, 0),
            };
            module_keys.push((
                module.id,
                module.paths.iter().next().cloned().unwrap_or_default(),
                (major, minor),
                ino,
            ));
            if unit() {
                return None;
            }
        }
        let (forwarding_declared, _) = crate::render::match_forwarding_inputs_counted(
            self.forwarding_inputs(),
            &module_keys,
            || {
                self.count_forwarding_match_visit();
                unit()
            },
        )?;
        let mut forwarding: BTreeSet<ModuleId> = forwarding_declared.into_iter().collect();
        for module in self.registry.modules() {
            if matches!(
                module.admission_class.as_deref(),
                Some("closure_array" | "closure-array")
            ) {
                forwarding.insert(module.id);
            }
            if unit() {
                return None;
            }
        }
        // Per-caller layer flags over the indexed edge keys, under the
        // final forwarding set: provider activity and refused backends
        // from each caller's own edges, exactly like the live
        // presentation reads them. The flags are order-free per-caller
        // ORs, so the index order never matters.
        let mut edge_flags: HashMap<CallerId, (bool, bool)> = HashMap::new();
        for (caller, keys) in sizes.edges.iter() {
            let mut active = false;
            let mut refused_backend = false;
            for (key_caller, module) in keys {
                // Every indexed edge key counts, exactly like the
                // admission lengths the commit folds from: the first
                // touch of a caller/module pair reserves its identity
                // unit here, inside the paced scan.
                if touched.entry(*caller).or_default().insert(*module) {
                    identity_units
                        .entry(*caller)
                        .and_modify(|count| *count = count.saturating_add(1))
                        .or_insert(1);
                }
                let Some(edge) = self.registry.edge(*key_caller, *module) else {
                    if unit() {
                        return None;
                    }
                    continue;
                };
                if !forwarding.contains(&edge.module) {
                    if edge.entry_count > 0 {
                        active = true;
                    }
                    if self
                        .registry
                        .module(edge.module)
                        .is_some_and(|module| module.admission == AdmissionState::Refused)
                    {
                        refused_backend = true;
                    }
                }
                if unit() {
                    return None;
                }
            }
            edge_flags.insert(*caller, (active, refused_backend));
        }
        let mut subset_modules = None;
        if let Some(subset) = subset {
            subset_modules = Some(self.subset_module_ids(subset, &mut unit)?);
        }
        // The distinct-module sets drop here: freeing the temporary
        // index needs no stride check, and the per-caller counts
        // above already rode the paced scans.
        drop(touched);
        Some(FoldContext {
            instances_by_caller,
            claimed_children,
            forwarding,
            edge_flags,
            identity_units,
            subset_modules,
        })
    }

    /// Fold one proven-ended caller's members into their modules'
    /// departed aggregates and carry its Joint-terminal contributions.
    /// Returns what folded (for the receipt) and whether the caller
    /// carried attributed calls (folded entries or claims). The commit
    /// folds every member exactly once from the paced per-pass
    /// indexes — no per-caller scans — and the subset flags and
    /// departed identities derive inside that same traversal, so the
    /// admitted cardinality covers the actual passes. The caller row
    /// itself is forgotten by the caller afterwards.
    pub(super) fn fold_caller_rendered_state(
        &mut self,
        id: CallerId,
        record: &crate::discovery::caller_registry::CallerRecord,
        folded: Option<&FoldContext>,
        pairs: Option<&mut PairFoldWork>,
        sizes: Option<&MemberSizes>,
        now_ns: u64,
    ) -> FoldedCaller {
        // Keymeta Task 7 (spec §17.5): a proven-ended caller queues
        // its info rows for the run-wide departed counts. Missing
        // callers fold nothing and count nothing, so this runs
        // unconditionally, ahead of the context-gated edge fold;
        // the bounded fold steps run in `retire_rendered_callers`.
        self.info.join_mut().enqueue_fold(id);
        let (Some(ctx), Some(pairs), Some(sizes)) = (folded, pairs, sizes) else {
            return FoldedCaller::default();
        };
        // The caller's live pair targets drop first: staged absolutes
        // land in the dropped-pair machinery (revival intact), so no
        // suspended pair pins the exited caller afterwards.
        self.drop_caller_pairs_for_fold(id, pairs);
        // The layer split reads the paced per-pass index: provider
        // activity and refused backends from this caller's own edges,
        // exactly like the live presentation reads them.
        let (active, refused_backend) = ctx.edge_flags.get(&id).copied().unwrap_or((false, false));
        let active_set: BTreeSet<CallerId> = active.then_some(id).into_iter().collect();
        let refused_set: BTreeSet<CallerId> = refused_backend.then_some(id).into_iter().collect();
        let mut entries = 0u64;
        let mut had_claims = false;
        // The module work rides inside the charged member traversal:
        // subset flags derive per folded member and the departed
        // identity emits on first touch, so no separate module pass
        // runs after the traversal.
        let status = self
            .caller_metadata
            .as_ref()
            .and_then(|metadata| metadata.status(id));
        let mut seen_modules: BTreeSet<ModuleId> = BTreeSet::new();
        let mut subset_edge = false;
        let mut subset_instanced = false;
        let mut folded_edges = Vec::new();
        if let Some(edge_keys) = sizes.edges.get(&id) {
            for (caller, module) in edge_keys {
                let Some((folded, claims)) = self.fold_caller_edge_for_fold(
                    *caller,
                    *module,
                    &ctx.forwarding,
                    &ctx.claimed_children,
                    &active_set,
                    &refused_set,
                    now_ns,
                ) else {
                    continue;
                };
                entries = entries.saturating_add(folded);
                had_claims = had_claims || claims;
                folded_edges.push((*caller, *module));
                if let Some(modules) = ctx.subset_modules.as_ref() {
                    subset_edge = subset_edge || modules.contains(module);
                }
                if seen_modules.insert(*module) {
                    self.insert_folded_module_identity(id, record, *module, status);
                }
            }
        }
        let mut folded_instances = Vec::new();
        let mut joined = false;
        if let Some(instance_ids) = ctx.instances_by_caller.get(&id) {
            for instance in instance_ids {
                let Some((module, joined_row, claims)) =
                    self.fold_caller_instance_for_fold(*instance, now_ns)
                else {
                    continue;
                };
                folded_instances.push(*instance);
                joined = joined || joined_row;
                had_claims = had_claims || claims;
                if let Some(modules) = ctx.subset_modules.as_ref() {
                    subset_instanced = subset_instanced || modules.contains(&module);
                }
                if seen_modules.insert(module) {
                    self.insert_folded_module_identity(id, record, module, status);
                }
            }
        }
        // Count-ownership summaries clear from the paced index, one
        // removal per key; the caller forgets its header at the call
        // site once they are all gone.
        if let Some(summary_keys) = sizes.summaries.get(&id) {
            for key in summary_keys {
                self.pairs.forget_summary(key);
            }
        }
        // Joint-terminal contributions, evaluated under the seated
        // subset exactly like the terminal evaluates live rows.
        let refused_mark = self.registry.take_registration_refused(id);
        self.note_folded_terminal_contribution(
            subset_edge,
            subset_instanced,
            refused_mark,
            joined,
            ctx.subset_modules.is_some(),
        );
        FoldedCaller {
            with_calls: entries > 0 || had_claims,
            edges: folded_edges,
            instances: folded_instances,
        }
    }

    /// Callers still referenced by pending work or a capture target, in
    /// one pass over those tables. Edges, instances, pairs and
    /// recoveries fold instead of pinning (their facts move to the
    /// departed aggregate and the dropped-pair machinery); gaps name
    /// folded callers by label and never pin either. Counts every
    /// examined row through `unit` and aborts (`None`) when it asks;
    /// the scan is pure, so the caller requeues and retries.
    pub(super) fn referenced_callers(
        &self,
        mut unit: impl FnMut() -> bool,
    ) -> Option<BTreeSet<CallerId>> {
        let mut referenced = BTreeSet::new();
        if let Some(capture) = self.coverage.capture()
            && let Some(bound) = capture.bound
        {
            referenced.insert(bound);
        }
        for id in self.native_owners.bound().map(|(caller, _)| caller) {
            referenced.insert(id);
            if unit() {
                return None;
            }
        }
        for id in self.successor.held().keys().copied() {
            referenced.insert(id);
            if unit() {
                return None;
            }
        }
        for id in self.leader_exit.unsettled() {
            referenced.insert(id);
            if unit() {
                return None;
            }
        }
        for id in self.semantic_tail.undecided() {
            referenced.insert(id);
            if unit() {
                return None;
            }
        }
        for pending in self.placement.pending() {
            referenced.insert(pending.caller);
            if unit() {
                return None;
            }
        }
        Some(referenced)
    }

    /// Caller rows retired into the counted aggregate.
    pub(crate) fn retired_callers(&self) -> u64 {
        self.fold.retired_caller_rows
    }

    /// Test-only: caller rows retired into the counted aggregates.
    #[cfg(test)]
    pub(crate) fn retired_caller_rows_for_test(&self) -> u64 {
        self.fold.retired_caller_rows
    }

    /// Service the deferred close queue one pin per stop check, at most
    /// [`FOLD_PLAN_STRIDE`] closes per fold credit (INV-2, D5): each
    /// drop may close a last-owner pidfd, so the drain paces like any
    /// I/O work. The call's spent fold credits pay for the pins their
    /// folds released (each credit already charges up to one stride of
    /// member units, pidfd custody included); a call that folded
    /// nothing still spends one credit on the backlog. The remainder
    /// stays queued under coordinator custody for the next pass, and a
    /// stop defers it the same way (the fold receipt already published).
    fn drain_close_queue(&mut self, stop: &dyn Fn() -> bool, credits: usize) {
        let budget = u64::try_from(credits.max(1))
            .unwrap_or(u64::MAX)
            .saturating_mul(FOLD_PLAN_STRIDE);
        let mut stride = scopekit_credit::Stride::new();
        while !self.fold.pending_close_queue.is_empty() {
            if stop() || !stride.spend_within(budget) {
                break;
            }
            drop(self.fold.pending_close_queue.pop());
        }
    }

    /// Terminal drain for the deferred close queue, run after output
    /// attempts while the coordinator is still alive. Every queued pin
    /// moves out of the coordinator first, so the coordinator's drop
    /// can never close them in one unchecked batch; then one pin
    /// closes per further-stop check. A set stop keeps the remainder,
    /// which the caller transfers to the established exit retention;
    /// a quiet drain closes everything. The per-pass drain closes at
    /// least as many pins per credit as the folds release, so the queue
    /// holds about one pass's folds plus a backlog the drain is working
    /// down; a quiet drain is bounded by the caller budget, and at most
    /// one close runs past a stop.
    pub(crate) fn drain_pending_closes_for_exit(
        &mut self,
        further_stop: &dyn Fn() -> bool,
    ) -> Vec<Arc<PidPin>> {
        let mut owned = std::mem::take(&mut self.fold.pending_close_queue);
        while !owned.is_empty() {
            if further_stop() {
                break;
            }
            drop(owned.pop());
        }
        owned
    }
}
