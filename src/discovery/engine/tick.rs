//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// Books one frame's deferral once (F4). Deferred work is delayed, never
    /// dropped, so it is scheduling evidence, not a loss; a provider it names
    /// is attached a frame later, which its causal timing measures.
    pub(super) fn note_frame_deferral(&mut self) {
        if !self.frame_deferred {
            self.frame_deferred = true;
            self.frame_deferrals = self.frame_deferrals.saturating_add(1);
        }
    }
    /// Runs one live discovery frame under its work budget (H-1).
    pub(super) fn with_live_frame<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        // A nested actual live scope reuses its existing allowance. The trace
        // wrapper alone never activates ordinary discovery or pause deferral.
        if self.trace_active.is_some() && self.frame_deadline_ns.is_some() {
            return work(self);
        }
        let prior_deadline = self.frame_deadline_ns;
        let prior_deferred = self.frame_deferred;
        // Preserve the ordinary disabled clock-failure policy.
        self.frame_deadline_ns = Some(self.trace_frame_deadline_ns.unwrap_or_else(|| {
            crate::attach::monotonic_ns().map_or(u64::MAX, |now| {
                now.saturating_add(self.frame_work_budget_ns)
            })
        }));
        self.frame_deferred = false;
        let result = work(self);
        self.frame_deadline_ns = prior_deadline;
        self.frame_deferred = prior_deferred;
        result
    }
    /// Called when the terminal drain is done: deferred records it still
    /// left undispatched are the one deferral that is a loss (F4). The
    /// end-of-run newcomer sweep runs first, so a pending birth gaps even
    /// when no deferral is owed.
    pub(crate) fn settle_frame_deferrals_at_capture_end(&mut self) {
        let unreturned: Vec<_> = self.getter_unreturned.iter().copied().collect();
        for view in unreturned {
            self.note_getter_unreturned(view);
        }
        self.note_graph_inputs_mutated();
        self.close_remaining_newcomer_gaps_at_finish();
        self.pending_loader_arm_scans.clear();
        if self.pending_discovery_records.is_empty() {
            return;
        }
        self.mark_live_loss("live discovery frame", UNFINISHED_DEFERRAL_LOSS);
        record_object_skips(
            &mut self.plan,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );
    }
    /// Installs one ring triple when the produced snapshot advances, or
    /// retains the entire prior triple when any produced cell regresses.
    /// Returns whether the snapshot was accepted; callers file the
    /// rejection on their own path (live folds it, the seal files it).
    pub(super) fn stash_ring_reading(
        &mut self,
        produced: ProducedSnapshot,
        consumed: crate::ring_accounting::RingConsumed,
        positions: crate::ring_accounting::RingPositions,
    ) -> bool {
        if !self.produced.replace_with(produced) {
            return false;
        }
        self.ring_consumed = consumed;
        self.ring_positions = positions;
        true
    }
    /// The stashed ring triple as raw cross-check inputs: kernel
    /// submitted totals plus userspace consumed totals and queued
    /// remainders derived from ring positions. Shared by
    /// [`Self::capture_facts`] and the terminal skew probe so both read
    /// the same account.
    pub(super) fn stashed_ring_readings(&self) -> crate::ring_accounting::RingReadings {
        crate::ring_accounting::RingReadings {
            discovery: crate::ring_accounting::RingReading {
                produced: self.produced.discovery,
                consumed: self.ring_consumed.discovery,
                dropped: self.counter_snapshot.ring_loss,
                queued: self.ring_positions.discovery.and_then(|positions| {
                    crate::ring_accounting::queued_records(
                        positions,
                        Some(crate::ring_accounting::DISCOVERY_RING_RECORD_BYTES),
                    )
                }),
            },
            events: crate::ring_accounting::RingReading {
                produced: self.produced.events,
                consumed: self.ring_consumed.events,
                // The EVENTS reserve-failure total lives in kernel
                // evidence, which the report merges (see
                // `evidence_for`); the engine never sees it.
                dropped: 0,
                queued: self
                    .ring_positions
                    .events
                    .and_then(|positions| crate::ring_accounting::queued_records(positions, None)),
            },
        }
    }
    /// Capture end: a tick-quantum deferral whose every deferred pid was
    /// rescanned later postponed work that then completed, so its records
    /// are withdrawn. Any view still owed keeps every record.
    pub(crate) fn withdraw_completed_quantum_deferrals(&mut self) {
        if self.quantum_deferral_unsettled || !self.quantum_deferred_views.is_empty() {
            return;
        }
        for record in std::mem::take(&mut self.quantum_deferral_records) {
            self.counters.object_skips.retain(|skip| *skip != record);
            self.plan.skipped.retain(|skip| *skip != record);
            for input in self.scan_inputs.values_mut() {
                input.counters.object_skips.retain(|skip| *skip != record);
            }
            self.capture_facts
                .visible_history_mut()
                .losses
                .remove(&scan_gap_key(&record));
        }
    }
    /// Whether a frame may skip the inventory sweep: no queued work, no
    /// refresh request, no resume-arm intent or owed getter pass, no
    /// staged facts, and a sweep-driven scope. Pid scope never defers —
    /// its per-tick sweep is the generation authority and already cheap —
    /// and anything queued forces the full pass. Resume intents and owed
    /// getter passes are served by the next pass without a refresh
    /// request, so they must keep the frame awake themselves. The `/proc`
    /// sweep itself is the only deferred work, bounded by the run loop's
    /// periodic forced full frame.
    pub(super) fn discovery_shallow_idle(&self) -> bool {
        !matches!(self.scope, Scope::Pid(_))
            && self.pending_global_retirement.is_none()
            && !self.global_retirement_frame_owed
            && self.pending_discovery_records.is_empty()
            && self.pending_loader_scans.is_empty()
            && self.retirement_intents.is_empty()
            && self.pending_retirements.is_empty()
            && self.pending_rejected_keys.is_empty()
            && self.ready_expected_removals.is_empty()
            && self.expected_target_exit_pending.is_none()
            && self.pending_leader_exit_views.is_empty()
            && self.refresh_queue.is_empty()
            && self.resume_arms.queue.is_empty()
            && self.getter_pass_owed.is_empty()
            && self.capture_facts.staged.is_none()
            && !self.learned_unapplied
            && self.pending_learned.is_empty()
    }
    /// One live frame's records: fresh pulls up to the shared allowance
    /// minus staged, Engine-held and already-pulled items, in collector
    /// quanta of at most `LIVE_DISCOVERY_DRAIN_QUANTUM`, stopping at the
    /// first that empties the queue or at the allowance. Pulled malformed
    /// items hold credits like records until the batch accounts them. A
    /// quantum stop is backlog, never failure; excess records stay unread
    /// in ring order for the next frame, and any overflow they cause is the
    /// producer's `ring_loss`. A real dequeue failure applies the pulled
    /// prefix, records a transport gap, and continues to the next tick
    /// (never-stop). `fresh_blocked` reports stopping for capacity without
    /// observing an empty queue — capacity-blocked, never empty — and is
    /// also latched sticky so the scheduler services backlog instead of a
    /// full sleep.
    pub(super) fn collect_frame_discovery(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool)> {
        let budget = Cell::new(self.shared_allowance_remaining(session, 0));
        let mut records = Vec::new();
        let mut malformed = 0u64;
        let mut observed_empty = false;
        for _ in 0..LIVE_DISCOVERY_FRAME_QUANTA {
            match Self::collect_discovery_records_budgeted(
                session,
                &budget,
                LIVE_DISCOVERY_DRAIN_QUANTUM,
            ) {
                Ok((drained, drained_malformed, empty)) => {
                    if empty {
                        observed_empty = true;
                        records.extend(drained);
                        malformed = malformed.saturating_add(drained_malformed);
                        break;
                    }
                    if drained.is_empty() && drained_malformed == 0 {
                        // No credit and nothing staged to transfer: the
                        // queue stays unobserved past the allowance.
                        break;
                    }
                    records.extend(drained);
                    malformed = malformed.saturating_add(drained_malformed);
                }
                // Never-stop: a transport failure applies the pulled
                // prefix, records a transport gap, and continues to the
                // next tick — never an abort that drops the prefix.
                Err(error) => {
                    let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                    records.extend(incomplete.records);
                    malformed = malformed.saturating_add(incomplete.malformed);
                    self.mark_deferral(
                        "live discovery transport",
                        skip_dedup::DeferralReason::TransportUnavailable {
                            records: records.len(),
                            malformed,
                        },
                    );
                    self.frame_fresh_blocked = false;
                    return Ok((records, malformed, false));
                }
            }
        }
        let fresh_blocked = !observed_empty;
        self.frame_fresh_blocked = fresh_blocked;
        Ok((records, malformed, fresh_blocked))
    }
    /// One graph credit (§1.6, §1.9): takes the boxed graph, steps exactly
    /// one phase, and restores it on every path. A refused graph stays boxed
    /// at its phase; later credits report no work while the debt keeps
    /// Finish pending. Never fails: no `?` between take and restore.
    pub(super) fn step_collected_graph(
        &mut self,
        session: &mut dyn EngineSession,
        q: Option<&CollectedFinishQ>,
        reserve: &SemanticResourceReserver,
        collect: &mut DiscoveryCollector<'_>,
    ) -> GraphService {
        let mut graph = self
            .collected_graph
            .take()
            .expect("a collected graph is stepped only while boxed");
        // A refused graph stays boxed at its phase; later credits report
        // no work while the debt keeps Finish pending. Closed is a
        // progress verdict: the graph continues through Install.
        if matches!(
            graph.verdict,
            Some(Verdict::RefusedUntouched | Verdict::RefusedRetained)
        ) {
            self.collected_graph = Some(graph);
            return GraphService::default();
        }
        let service = self.step_graph_inner(session, q, reserve, collect, &mut graph);
        if graph.reclaim_forgotten {
            // Reclaim refusal (§1.9): the handoff already moved to the
            // Engine chain; the unprovable graph stays process-lifetime
            // (never dropped) while Finish continues with its install.
            let installed = graph.installed;
            std::mem::forget(graph);
            return GraphService {
                changed: installed,
                progressed: true,
                named_generation_lost: false,
            };
        }
        if matches!(graph.phase, GraphPhase::Done) {
            // Done (item 13): chain the handoff without allocating, drop the
            // graph, and report `changed` only after Install.
            let installed = graph.installed;
            if let Some(mut handoff) = graph.handoff.take() {
                handoff.prev = self.retired_files.take();
                self.retired_files = Some(handoff);
            }
            GraphService {
                changed: installed,
                progressed: true,
                named_generation_lost: false,
            }
        } else {
            self.collected_graph = Some(graph);
            service
        }
    }
    /// One phase step: T4's Intake, T4a's Freeze..Plan, T4b's
    /// Handoff..Done with native success mapping. Facts content and
    /// Install steps 6-8 are T5's stubs.
    pub(super) fn step_graph_inner(
        &mut self,
        session: &mut dyn EngineSession,
        q: Option<&CollectedFinishQ>,
        reserve: &SemanticResourceReserver,
        collect: &mut DiscoveryCollector<'_>,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        // Epoch rule (finding 2): from Freeze through NativePoll, every
        // credit first compares the graph-input epoch. A mismatch before
        // native mutation refuses untouched; after mutation the native
        // debt is retained. Install revalidates with its own scalars.
        if matches!(
            graph.phase,
            GraphPhase::Freeze
                | GraphPhase::Selection
                | GraphPhase::Pins
                | GraphPhase::RawCopy
                | GraphPhase::RebindAuth
                | GraphPhase::Rebind
                | GraphPhase::Plan
                | GraphPhase::Facts
                | GraphPhase::Handoff
                | GraphPhase::RemovedCopy
                | GraphPhase::NativePrepare
                | GraphPhase::NativeBegin
                | GraphPhase::NativePoll
        ) && self.graph_inputs_epoch != graph.epoch
        {
            if graph.mutated {
                graph.verdict = Some(Verdict::RefusedRetained);
                self.collected_graph_refusal
                    .get_or_insert("native ownership uncertain");
            } else {
                self.refuse_graph_before_native(graph);
            }
            return Self::graph_idle(true);
        }
        match graph.phase {
            GraphPhase::Intake => self.step_graph_intake(graph),
            GraphPhase::Freeze => {
                graph.epoch = self.graph_inputs_epoch;
                graph.pins_revision = self.pinned.revision();
                graph.plan_slots = self.plan.slots.len();
                graph.phase = GraphPhase::Selection;
                Self::graph_idle(true)
            }
            GraphPhase::Selection => self.step_graph_selection(graph, reserve),
            GraphPhase::Pins => self.step_graph_pins(graph, reserve),
            GraphPhase::RawCopy => self.step_graph_raw_copy(graph, reserve),
            GraphPhase::RebindAuth => self.step_graph_rebind_auth(graph, reserve),
            GraphPhase::Rebind => self.step_graph_rebind(graph, reserve),
            GraphPhase::Plan => self.step_graph_plan(graph, reserve),
            GraphPhase::Facts => self.step_graph_facts(graph, reserve),
            GraphPhase::Handoff => self.step_graph_handoff(graph, reserve),
            GraphPhase::RemovedCopy => self.step_graph_removed_copy(session, graph, reserve),
            GraphPhase::NativePrepare => self.step_graph_native_prepare(session, q, reserve, graph),
            GraphPhase::NativeBegin => self.step_graph_native_begin(session, q, graph),
            GraphPhase::NativePoll => self.step_graph_native_poll(session, q, graph),
            GraphPhase::Install => self.step_graph_install(graph),
            GraphPhase::Consume => self.step_graph_consume(session, collect, graph),
            GraphPhase::Reclaim => self.step_graph_reclaim(graph, reserve),
            GraphPhase::Done => GraphService::default(),
        }
    }
    /// Intake (§1.4): one intent per credit over `retirement_intents`.
    /// The cursor never wraps: an exhausted range finalizes to Freeze.
    pub(super) fn step_graph_intake(&mut self, graph: &mut CollectedGraph) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        let next = match graph.intake_after {
            None => self.retirement_intents.keys().next().copied(),
            Some(after) => self
                .retirement_intents
                .range((Excluded(after), Unbounded))
                .next()
                .map(|(view, _)| *view),
        };
        let idle = GraphService {
            changed: false,
            progressed: true,
            named_generation_lost: false,
        };
        let Some(view) = next else {
            // After the last key: disclose the unproven count once (R-24),
            // then Freeze.
            if graph.unproven > 0 {
                self.mark_partial(
                    "live discovery lifecycle",
                    &format!(
                        "{} retirements not proven at the terminal stop were not performed; their originals stay attached until Session cleanup",
                        graph.unproven
                    ),
                );
            }
            graph.phase = GraphPhase::Freeze;
            return idle;
        };
        graph.intake_after = Some(view);
        #[cfg(test)]
        {
            self.collected_intake_intents = self.collected_intake_intents.saturating_add(1);
        }
        let Some(cause) = self.retirement_intents.get(&view).copied() else {
            // Unreachable: the barrier fences dispatch while a graph exists,
            // so intents only leave through Intake and Consume.
            return idle;
        };
        if self.views.iter().all(|owner| owner.id() != view) {
            // No ProcessView: drop the intent now; no ID release at Q.
            self.retirement_intents.remove(&view);
            self.ready_expected_removals.remove(&view);
            return idle;
        }
        if cause == RetirementCause::ExecRefresh {
            // OD-3: an exec refresh observed before the terminal stop is not
            // rescanned. The view stays.
            self.retirement_intents.remove(&view);
            self.mark_partial(
                "live discovery lifecycle",
                "an exec refresh observed before the terminal stop was not rescanned",
            );
            return idle;
        }
        let retained = self
            .views
            .iter()
            .find(|owner| owner.id() == view)
            .expect("view presence checked above");
        let ready = if self.ready_expected_removals.contains(&view)
            && cause == RetirementCause::ExpectedRemoval
        {
            Ok(true)
        } else {
            retirement_ready(cause, retained)
        };
        self.settle_intake_ready(graph, view, ready);
        idle
    }
    /// Selection (§1.6): count through the after-cursors, reserve,
    /// then insert — one key per credit, retirements first, then rejected
    /// keys. An empty selection finishes at Done with no copy and no
    /// publish; otherwise the sets seal into a `ConservativePinSelection`
    /// (the Engine sets stay the owners). A refused reservation inserts
    /// nothing; a seal refusal keeps the takes for Reclaim.
    pub(super) fn step_graph_selection(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        if graph.sel_storage.is_none() {
            // Count pass: walk both sets without inserting.
            if let Some(next) = match graph.sel_after_view {
                None => self.pending_retirements.first().copied(),
                Some(after) => self
                    .pending_retirements
                    .range((Excluded(after), Unbounded))
                    .next()
                    .copied(),
            } {
                graph.sel_after_view = Some(next);
                graph.sel_count.0 = graph.sel_count.0.saturating_add(1);
                return Self::graph_idle(true);
            }
            if let Some(next) = match graph.sel_after_key {
                None => self.pending_rejected_keys.first().copied(),
                Some(after) => self
                    .pending_rejected_keys
                    .range((Excluded(after), Unbounded))
                    .next()
                    .copied(),
            } {
                graph.sel_after_key = Some(next);
                graph.sel_count.1 = graph.sel_count.1.saturating_add(1);
                return Self::graph_idle(true);
            }
            if graph.sel_count == (0, 0) {
                graph.phase = GraphPhase::Done;
                return Self::graph_idle(true);
            }
            let storage =
                ConservativePinSelection::storage_bound(graph.sel_count.0, graph.sel_count.1)
                    .and_then(|bytes| reserve.reserve(bytes).ok());
            let Some(storage) = storage else {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            };
            graph.sel_storage = Some(storage);
            graph.sel_after_view = None;
            graph.sel_after_key = None;
            return Self::graph_idle(true);
        }
        // Insert pass: the reservation precedes every insert.
        if let Some(next) = match graph.sel_after_view {
            None => self.pending_retirements.first().copied(),
            Some(after) => self
                .pending_retirements
                .range((Excluded(after), Unbounded))
                .next()
                .copied(),
        } {
            graph.sel_after_view = Some(next);
            graph.sel_retired.insert(next);
            return Self::graph_idle(true);
        }
        if let Some(next) = match graph.sel_after_key {
            None => self.pending_rejected_keys.first().copied(),
            Some(after) => self
                .pending_rejected_keys
                .range((Excluded(after), Unbounded))
                .next()
                .copied(),
        } {
            graph.sel_after_key = Some(next);
            graph.sel_rejected.insert(next);
            return Self::graph_idle(true);
        }
        let storage = graph.sel_storage.take().expect("reserved above");
        let retired = std::mem::take(&mut graph.sel_retired);
        let rejected = std::mem::take(&mut graph.sel_rejected);
        match ConservativePinSelection::from_reserved_originals(retired, rejected, storage, reserve)
        {
            Ok(selection) => {
                graph.selection = Some(selection);
                graph.phase = GraphPhase::Pins;
            }
            Err(refusal) => {
                let (retired, rejected, storage) = refusal.into_originals();
                graph.sel_retired = retired;
                graph.sel_rejected = rejected;
                graph.sel_storage = Some(storage);
                self.refuse_graph_before_native(graph);
            }
        }
        Self::graph_idle(true)
    }
    /// Pins (§1.6): one strided conservative copy credit. Ready advances
    /// to RawCopy; any refusal keeps the originals.
    pub(super) fn step_graph_pins(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        let Some(selection) = graph.selection.as_ref() else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        match self
            .pinned
            .poll_conservative_copy(&mut graph.pins, selection, reserve, GRAPH_STRIDE)
        {
            Ok(GraphStep::Ready) => {
                graph.phase = GraphPhase::RawCopy;
                Self::graph_idle(true)
            }
            Ok(GraphStep::Advanced) => Self::graph_idle(true),
            Ok(GraphStep::Yielded) => Self::graph_idle(false),
            Err(_) => {
                self.refuse_graph_before_native(graph);
                Self::graph_idle(true)
            }
        }
    }
    /// RawCopy (§1.6): surviving scanned rows (view not retired, key not
    /// rejected) are measured with `ScannedInputMeasure`, reserved, then
    /// cloned exact by `ScannedModuleCopy` into an exactly preallocated
    /// `raw_rows`, and sealed into `RetainedScannedInputs`. Each module
    /// visit costs one leaf; measure and copy steps cost one leaf each,
    /// up to `GRAPH_STRIDE` per credit.
    pub(super) fn step_graph_raw_copy(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if graph.selection.is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if graph.raw_measure.is_none() {
            match ScannedInputMeasure::new(self.modules.len()) {
                Ok(measure) => {
                    graph.raw_measure = Some(measure);
                    graph.raw_index = 0;
                    graph.raw_included = 0;
                }
                Err(_) => {
                    self.refuse_graph_before_native(graph);
                    return Self::graph_idle(true);
                }
            }
        }
        if graph.raw_storage.is_none() {
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let Some(source) = self.modules.get(graph.raw_index) else {
                    break;
                };
                if Self::graph_module_retained(graph, &source.scanned) {
                    let done = match graph
                        .raw_measure
                        .as_mut()
                        .expect("the measure is seeded above")
                        .step(&source.scanned)
                    {
                        Ok(done) => done,
                        Err(_) => {
                            self.refuse_graph_before_native(graph);
                            return Self::graph_idle(true);
                        }
                    };
                    if done {
                        graph.raw_included += 1;
                        graph.raw_index += 1;
                    }
                } else {
                    graph.raw_index += 1;
                }
                leaves += 1;
            }
            if graph.raw_index < self.modules.len() {
                return Self::graph_idle(true);
            }
            let bytes = graph
                .raw_measure
                .as_ref()
                .expect("the measure is seeded above")
                .bytes();
            match reserve.reserve(bytes) {
                Ok(storage) => {
                    graph.raw_storage = Some(storage);
                    graph.raw_rows = Vec::with_capacity(graph.raw_included);
                    graph.raw_copy = Some(ScannedModuleCopy::new());
                    graph.raw_index = 0;
                }
                Err(_) => {
                    self.refuse_graph_before_native(graph);
                }
            }
            return Self::graph_idle(true);
        }
        if graph.raw.is_none() {
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let Some(source) = self.modules.get(graph.raw_index) else {
                    break;
                };
                if Self::graph_module_retained(graph, &source.scanned) {
                    let cursor = graph.raw_copy.as_mut().expect("the copy opens at seal");
                    if cursor.step(&source.scanned, &mut graph.raw_rows) {
                        graph.raw_index += 1;
                    }
                } else {
                    graph.raw_index += 1;
                }
                leaves += 1;
            }
            if graph.raw_index < self.modules.len() {
                return Self::graph_idle(true);
            }
            let rows = std::mem::take(&mut graph.raw_rows);
            let storage = graph
                .raw_storage
                .take()
                .expect("the storage is reserved above");
            debug_assert_eq!(
                rows.capacity(),
                rows.len(),
                "raw rows are preallocated exact"
            );
            match RetainedScannedInputs::from_reserved_originals(rows, storage) {
                Ok(raw) => {
                    graph.raw = Some(raw);
                    graph.phase = GraphPhase::RebindAuth;
                }
                Err(refusal) => {
                    let (rows, storage) = refusal.into_originals();
                    graph.raw_rows = rows;
                    graph.raw_storage = Some(storage);
                    self.refuse_graph_before_native(graph);
                }
            }
            return Self::graph_idle(true);
        }
        graph.phase = GraphPhase::RebindAuth;
        Self::graph_idle(true)
    }

    /// RebindAuth (§1.6, spec §7 E13): one strided build credit for the
    /// sealed terminal authority — the live views minus this
    /// transaction's retirements — under the graph epoch and a
    /// reservation taken up front. Each credit inserts or subtracts at
    /// most `GRAPH_STRIDE` views; every Rebind credit then reuses the
    /// sealed set with no scan. Any reservation or custody failure
    /// refuses before native mutation, exactly like the Selection build.
    pub(super) fn step_graph_rebind_auth(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        if graph.selection.is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if graph.auth_storage.is_none() {
            let storage = ClaimAuthority::storage_bound(self.views.len())
                .and_then(|bytes| reserve.reserve(bytes).ok());
            let Some(storage) = storage else {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            };
            graph.auth_storage = Some(storage);
            graph.auth_index = 0;
            graph.auth_retired_after = None;
            return Self::graph_idle(true);
        }
        // Insert pass: up to one stride of live views per credit. The
        // epoch fence freezes the live list while this runs: any
        // view-set mutation refuses the next credit before it reads.
        if graph.auth_index < self.views.len() {
            let until = self
                .views
                .len()
                .min(graph.auth_index.saturating_add(GRAPH_STRIDE));
            for position in graph.auth_index..until {
                graph.auth_set.insert(self.views[position].id());
                #[cfg(test)]
                {
                    self.graph_authority_visits = self.graph_authority_visits.saturating_add(1);
                }
            }
            graph.auth_index = until;
            return Self::graph_idle(true);
        }
        // Subtract pass: up to one stride of retirements per credit.
        let subtracted = {
            let Some(selection) = graph.selection.as_ref() else {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            };
            let mut finished = false;
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let next = match graph.auth_retired_after {
                    None => selection.retired().first().copied(),
                    Some(after) => selection
                        .retired()
                        .range((Excluded(after), Unbounded))
                        .next()
                        .copied(),
                };
                let Some(next) = next else {
                    finished = true;
                    break;
                };
                graph.auth_retired_after = Some(next);
                graph.auth_set.remove(&next);
                #[cfg(test)]
                {
                    self.graph_authority_visits = self.graph_authority_visits.saturating_add(1);
                }
                leaves += 1;
            }
            finished
        };
        if !subtracted {
            return Self::graph_idle(true);
        }
        // Seal: the set only shrank since the reservation, so the
        // live-count reservation covers it; refuse closed otherwise.
        let set = std::mem::take(&mut graph.auth_set);
        let sealed = ClaimAuthority::storage_bound(set.len()).is_some_and(|bytes| {
            graph
                .auth_storage
                .as_ref()
                .is_some_and(|storage| reserve.covers(storage, bytes))
        });
        if !sealed {
            graph.auth_set = set;
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        graph.rebind_authority = Some(ClaimAuthority::Views(set));
        graph.phase = GraphPhase::Rebind;
        Self::graph_idle(true)
    }

    /// Rebind (§1.6): one strided scanned-rebind credit over the sealed
    /// raw inputs. Ready advances to Plan; any refusal keeps the
    /// originals and cancels the rebind cursor.
    pub(super) fn step_graph_rebind(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        // Terminal ownership (merge-ownership spec §7 E13): the rebind
        // files claims only for live views outside this transaction's
        // retirements. Carried rows still reconcile (their exact attached
        // targets ride into the terminal plan) but own nothing — the
        // sealed authority the RebindAuth phase built once under this
        // graph's epoch, reused by every credit with no scan.
        let Some(authority) = graph.rebind_authority.as_ref() else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        match graph.pins.poll_scanned_rebind(
            &mut graph.raw,
            &mut graph.rebind,
            reserve,
            GRAPH_STRIDE,
            authority,
        ) {
            Ok(GraphStep::Ready) => {
                graph.phase = GraphPhase::Plan;
                Self::graph_idle(true)
            }
            Ok(GraphStep::Advanced) => Self::graph_idle(true),
            Ok(GraphStep::Yielded) => Self::graph_idle(false),
            Err(_) => {
                self.refuse_graph_before_native(graph);
                Self::graph_idle(true)
            }
        }
    }

    /// Plan (§1.6): one strided conservative plan rebuild over the
    /// rebound modules and the loaned pins output. Ready advances to
    /// Facts; any refusal (or a missing loaned input) keeps the
    /// originals and cancels the plan cursor.
    pub(super) fn step_graph_plan(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        let (Some(modules), Some(pins)) = (graph.rebind.modules(), graph.pins.loaned_output())
        else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        let facts = &self.capture_facts;
        let mut stable_id = |object: PinnedObjectId| facts.module_id_for_object(pins, object).ok();
        let sources =
            plan::ConservativePlanSources::new(modules, &self.manifests, pins, self.broad_admit);
        match self.plan.poll_conservative_rebuild(
            sources,
            &mut stable_id,
            &mut graph.plan,
            reserve,
            GRAPH_STRIDE,
        ) {
            Ok(GraphStep::Ready) => {
                graph.phase = GraphPhase::Facts;
                Self::graph_idle(true)
            }
            Ok(GraphStep::Advanced) => Self::graph_idle(true),
            Ok(GraphStep::Yielded) => Self::graph_idle(false),
            Err(_) => {
                self.refuse_graph_before_native(graph);
                Self::graph_idle(true)
            }
        }
    }

    /// Facts (§1.8): one `live_candidate_with_pending` row per step.
    /// Each row writes only graph buffers, preallocated from a measured
    /// bound, up to one stride of entries per credit.
    pub(super) fn step_graph_facts(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        match graph.facts.step {
            FactsStep::Overlay => {
                // Overlay merges cannot be detected here: the scan-only
                // alias map is private to identity.rs. Live pins are
                // canonical at Freeze on the manifest-free path (every
                // install canonicalizes), and the uncertainty flag rides
                // the copy; a T2b followup must surface a merge detector
                // before manifest captures can rely on this row.
                graph.facts.advance(FactsStep::BindingSkips);
                Self::graph_idle(true)
            }
            FactsStep::BindingSkips => {
                // No bind failures exist below: the rebind cursor binds
                // losslessly (T2b H2a), and ambiguity records are always
                // pre-published before a key reaches the pending set, so
                // the replay's republish is a dedup hit the graph matches
                // by holding no copy. G11 proves both sides empty.
                graph.facts.advance(FactsStep::SelectionLowering);
                Self::graph_idle(true)
            }
            FactsStep::SelectionLowering => self.step_facts_lowering(graph, reserve),
            FactsStep::ObjectSkips => self.step_facts_object_skips(graph, reserve),
            FactsStep::Corroboration => self.step_facts_corroboration(graph, reserve),
            FactsStep::Fallbacks => self.step_facts_fallbacks(graph, reserve),
            FactsStep::Claims => self.step_facts_claims(graph, reserve),
            FactsStep::Tables => self.step_facts_tables(graph, reserve),
            FactsStep::Done => {
                graph.phase = GraphPhase::Handoff;
                Self::graph_idle(true)
            }
        }
    }

    /// SelectionLowering (§1.8): manifest selection tables over a
    /// graph-owned scratch clone of the cursor plan. Admissions are
    /// discarded — the cursor plan already carries the admitted state,
    /// so none are installed at Q — and refusals become skips with the
    /// legacy subject. Outcomes match the twin exactly: they depend
    /// only on policy, present modules, object match and key sets, all
    /// equal across twins; the scratch mutations are dropped. One table
    /// per credit: `add_selection_table` scans the slot keys.
    pub(super) fn step_facts_lowering(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if !graph.facts.measured {
            let mut tables = 0usize;
            let mut overflow = false;
            for manifest in &self.manifests {
                match tables.checked_add(manifest.selection_evidence.tables.len()) {
                    Some(total) => tables = total,
                    None => overflow = true,
                }
            }
            let per = std::mem::size_of::<Skipped>()
                .checked_add(FACTS_REFUSAL_REASON_BOUND)
                .and_then(|per| per.checked_add(OWNED_ALLOCATION_PADDING));
            let bound = per
                .and_then(|per| tables.checked_mul(per))
                .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING));
            if overflow || bound.is_none() {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            let Some(lease) = self.facts_reserve(graph, reserve, bound) else {
                return Self::graph_idle(true);
            };
            // Live: refusal skips move into the counters at Install.
            graph.facts.live_storage.push(lease);
            graph.facts.skips.reserve(tables);
            graph.facts.measured = true;
        }
        if self.manifests.is_empty() {
            graph.facts.advance(FactsStep::ObjectSkips);
            return Self::graph_idle(true);
        }
        if graph.facts.scratch.is_none() {
            let ready = graph.plan.plan().is_some() && graph.plan.required_bytes().is_some();
            if !ready {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            let required = graph.plan.required_bytes();
            let Some(lease) = self.facts_reserve(graph, reserve, required) else {
                return Self::graph_idle(true);
            };
            let clone = graph.plan.plan().cloned();
            let Some(clone) = clone else {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            };
            graph.facts.scratch_storage = Some(lease);
            graph.facts.scratch = Some(clone);
        }
        if graph.pins.loaned_output().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        // One table per credit; manifests without a provider or module
        // are skipped exactly like `lower_manifest_selection_tables`.
        loop {
            let at = (graph.facts.scratch_manifest, graph.facts.scratch_table);
            if at.0 >= self.manifests.len() {
                graph.facts.advance(FactsStep::ObjectSkips);
                return Self::graph_idle(true);
            }
            let manifest = &self.manifests[at.0];
            let g = &mut *graph;
            let (pins, facts) = (&g.pins, &mut g.facts);
            let loaned = pins.loaned_output().expect("loaned pins checked above");
            let scratch = facts.scratch.as_mut().expect("scratch cloned above");
            let Some(provider) = manifest_module_object(manifest, loaned) else {
                facts.scratch_manifest += 1;
                facts.scratch_table = 0;
                continue;
            };
            let Some(module) = scratch
                .modules
                .iter()
                .find(|module| module.object == provider)
                .map(|module| module.id)
            else {
                facts.scratch_manifest += 1;
                facts.scratch_table = 0;
                continue;
            };
            let mut targets = manifest_selection_targets(manifest, loaned).skip(at.1);
            let Some((_, targets)) = targets.next() else {
                facts.scratch_manifest += 1;
                facts.scratch_table = 0;
                continue;
            };
            facts.scratch_table += 1;
            if let Err(reason) = scratch.add_selection_table(&self.plan, module, targets) {
                facts.skips.push_back(Skipped {
                    subject: "offline interface selection".into(),
                    reason,
                });
            }
            return Self::graph_idle(true);
        }
    }

    /// ObjectSkips (§1.8): the `record_object_skips` append delta over
    /// the cursor plan, in twin order. The retain half is vacuous at Q:
    /// the cursor plan carries only fresh-broad skips (manifest orphans,
    /// never scan gaps), and removal cannot newly attach a gap. The delta
    /// also seeds the counters and plan dedup sets Install steps 7-8 use.
    pub(super) fn step_facts_object_skips(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if graph.plan.plan().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            // Strided measure over old counters, cursor skips and graph
            // skips. The plan delta takes old plus graph skips live; the
            // cursor skips only seed the private dedup sets.
            let old_len = self.counters.object_skips.len();
            let cursor_len = graph
                .plan
                .plan()
                .map(|plan| plan.skipped.len())
                .unwrap_or(0);
            let skips_len = graph.facts.skips.len();
            let total = old_len.saturating_add(cursor_len).saturating_add(skips_len);
            let from = graph.facts.index;
            let until = total.min(from.saturating_add(GRAPH_STRIDE));
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for position in from..until {
                let skip = if position < old_len {
                    &self.counters.object_skips[position]
                } else if position - old_len < cursor_len {
                    &graph.plan.plan().expect("cursor checked above").skipped[position - old_len]
                } else {
                    &graph.facts.skips[position - old_len - cursor_len]
                };
                match facts_skip_bound(skip.subject.len(), skip.reason.len())
                    .and_then(|bound| bytes.checked_add(bound))
                {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.index = until;
            graph.facts.measure_bytes = bytes;
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if until < total {
                return Self::graph_idle(true);
            }
            let private = old_len
                .checked_add(cursor_len)
                .and_then(|n| n.checked_add(skips_len))
                .and_then(|n| n.checked_mul(FACTS_TREE_ENTRY_OVERHEAD * 2 + 1));
            // Live: the plan-delta skip entries plus their deque buffer;
            // the deque may allocate up to twice the reserved capacity.
            let live = old_len
                .checked_add(skips_len)
                .and_then(|n| n.checked_mul(std::mem::size_of::<Skipped>() * 2))
                .and_then(|buffer| bytes.checked_add(buffer));
            let Some(live_lease) = self.facts_reserve(graph, reserve, live) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph
                .facts
                .plan_skipped
                .reserve(old_len.saturating_add(graph.facts.skips.len()));
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            let cursor_len = graph
                .plan
                .plan()
                .map(|plan| plan.skipped.len())
                .unwrap_or(0);
            let from = graph.facts.index;
            let until = cursor_len.min(from.saturating_add(GRAPH_STRIDE));
            for position in from..until {
                let skip =
                    graph.plan.plan().expect("cursor checked above").skipped[position].clone();
                graph
                    .facts
                    .plan_dedup
                    .insert((skip.subject.clone(), skip.reason.clone()));
            }
            graph.facts.index = until;
            if until >= cursor_len {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 2 {
            let old_len = self.counters.object_skips.len();
            let from = graph.facts.index;
            let until = old_len.min(from.saturating_add(GRAPH_STRIDE));
            for position in from..until {
                let skip = self.counters.object_skips[position].clone();
                let pair = (skip.subject.clone(), skip.reason.clone());
                graph.facts.dedup.insert(pair.clone());
                if graph.facts.plan_dedup.insert(pair) {
                    graph.facts.plan_skipped.push_back(skip);
                }
            }
            graph.facts.index = until;
            if until >= old_len {
                graph.facts.substep = 3;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        let skips_len = graph.facts.skips.len();
        let from = graph.facts.index;
        let until = skips_len.min(from.saturating_add(GRAPH_STRIDE));
        for position in from..until {
            let skip = graph.facts.skips[position].clone();
            let pair = (skip.subject.clone(), skip.reason.clone());
            if graph.facts.plan_dedup.insert(pair) {
                graph.facts.plan_skipped.push_back(skip);
            }
        }
        graph.facts.index = until;
        if until >= skips_len {
            graph.facts.advance(FactsStep::Corroboration);
        }
        Self::graph_idle(true)
    }

    /// Corroboration (§1.8): retain the entries whose objects all survive
    /// in the cursor plan modules with loaned summaries; the rest name
    /// invalidated old-plan modules. Mirrors the retain row exactly.
    pub(super) fn step_facts_corroboration(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if graph.pins.loaned_output().is_none() || graph.plan.plan().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            let old_len = self.counters.corroboration.len();
            let from = graph.facts.index;
            let until = old_len.min(from.saturating_add(GRAPH_STRIDE));
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for entry in &self.counters.corroboration[from..until] {
                match facts_corroboration_entry_bound(entry.0.len())
                    .and_then(|per| bytes.checked_add(per))
                {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.index = until;
            graph.facts.measure_bytes = bytes;
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if until < old_len {
                return Self::graph_idle(true);
            }
            let private = self
                .plan
                .modules
                .len()
                .checked_add(
                    graph
                        .plan
                        .plan()
                        .map(|plan| plan.modules.len())
                        .unwrap_or(0),
                )
                .and_then(|n| {
                    n.checked_mul(
                        std::mem::size_of::<PinnedObjectId>()
                            .checked_add(std::mem::size_of::<(usize, u8)>())?
                            .checked_add(FACTS_TREE_ENTRY_OVERHEAD)?,
                    )
                });
            // Live: the retained corroboration entries; private: the
            // old-plan object index. Same total as one reservation.
            let Some(live_lease) = self.facts_reserve(graph, reserve, Some(bytes)) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph.facts.corroboration.reserve(old_len);
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            // Old-plan object index for invalidation lookups.
            let modules_len = self.plan.modules.len();
            let from = graph.facts.index;
            let until = modules_len.min(from.saturating_add(GRAPH_STRIDE));
            for (position, module) in self.plan.modules[from..until].iter().enumerate() {
                graph
                    .facts
                    .module_by_object
                    .entry(module.object)
                    .and_modify(|slot| slot.1 = slot.1.saturating_add(1).min(2))
                    .or_insert((from + position, 1));
            }
            graph.facts.index = until;
            if until >= modules_len {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 2 {
            // Cursor-plan module objects, sliced directly: the twin's
            // rebuilt set with no whole-plan Vec per credit.
            let modules_len = graph
                .plan
                .plan()
                .map(|plan| plan.modules.len())
                .unwrap_or(0);
            let from = graph.facts.index;
            let until = modules_len.min(from.saturating_add(GRAPH_STRIDE));
            let cursor = graph.plan.plan().expect("cursor checked above");
            for module in &cursor.modules[from..until] {
                graph.facts.module_objects.insert(module.object);
            }
            graph.facts.index = until;
            if until >= modules_len {
                graph.facts.substep = 3;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        let old_len = self.counters.corroboration.len();
        let from = graph.facts.index;
        let mut units = 0usize;
        let mut position = from;
        while position < old_len && units < GRAPH_STRIDE {
            let (objects, _) = &self.counters.corroboration[position];
            units = units.saturating_add(1).saturating_add(objects.len());
            let loaned = graph
                .pins
                .loaned_output()
                .expect("loaned pins checked above");
            let keep = !objects.is_empty()
                && objects.iter().all(|object| {
                    graph.facts.module_objects.contains(object) && loaned.summary(*object).is_some()
                });
            if keep {
                let entry = self.counters.corroboration[position].clone();
                graph.facts.corroboration.push(entry);
            } else {
                let mut invalidated = Vec::new();
                for object in objects {
                    if let Some((index, _)) = graph.facts.module_by_object.get(object) {
                        invalidated.push(self.plan.modules[*index].id);
                    }
                }
                for module in invalidated {
                    graph.facts.invalidated_modules.insert(module);
                }
            }
            position += 1;
        }
        graph.facts.index = position;
        if position >= old_len {
            graph.facts.advance(FactsStep::Fallbacks);
        }
        Self::graph_idle(true)
    }

    /// Fallbacks (§1.8): retain the fallbacks whose replacement keeps a
    /// loaned summary with its proof in the cursor plan; the rest name
    /// invalidated manifest objects. Unit-counted: one entry minimum per
    /// credit so a large proof still makes progress.
    pub(super) fn step_facts_fallbacks(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if graph.pins.loaned_output().is_none() || graph.plan.plan().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            let old_len = self.counters.manifest_fallbacks.len();
            let from = graph.facts.index;
            let until = old_len.min(from.saturating_add(GRAPH_STRIDE));
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for fallback in &self.counters.manifest_fallbacks[from..until] {
                match facts_fallback_entry_bound(
                    fallback.proof.tables.len(),
                    fallback.proof.required_targets.len(),
                )
                .and_then(|per| bytes.checked_add(per))
                {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.index = until;
            graph.facts.measure_bytes = bytes;
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if until < old_len {
                return Self::graph_idle(true);
            }
            let per = std::mem::size_of::<plan::AttachKey>()
                .checked_add(std::mem::size_of::<usize>())
                .and_then(|per| per.checked_add(FACTS_TREE_ENTRY_OVERHEAD));
            let private = per.and_then(|per| {
                graph
                    .plan
                    .plan()
                    .map(|plan| plan.slots.len())
                    .unwrap_or(0)
                    .checked_mul(per)
            });
            // Live: the retained fallback entries; private: the
            // cursor-plan slot index. Same total as one reservation.
            let Some(live_lease) = self.facts_reserve(graph, reserve, Some(bytes)) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph.facts.fallbacks.reserve(old_len);
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            // Cursor-plan slot index for proof target lookups, sliced
            // directly off the cursor plan: no whole-plan Vec per credit.
            let slots_len = graph.plan.plan().map(|plan| plan.slots.len()).unwrap_or(0);
            let from = graph.facts.index;
            let until = slots_len.min(from.saturating_add(GRAPH_STRIDE));
            let cursor = graph.plan.plan().expect("cursor checked above");
            for (offset, slot) in cursor.slots[from..until].iter().enumerate() {
                graph.facts.slot_index.insert(
                    plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    },
                    from + offset,
                );
            }
            graph.facts.index = until;
            if until >= slots_len {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        let old_len = self.counters.manifest_fallbacks.len();
        let from = graph.facts.index;
        let mut units = 0usize;
        let mut position = from;
        while position < old_len && (units < GRAPH_STRIDE || position == from) {
            let fallback = &self.counters.manifest_fallbacks[position];
            units = units
                .saturating_add(1)
                .saturating_add(fallback.proof.tables.len())
                .saturating_add(fallback.proof.required_targets.len().saturating_mul(2));
            let loaned = graph
                .pins
                .loaned_output()
                .expect("loaned pins checked above");
            let cursor = graph.plan.plan().expect("cursor checked above");
            let keep = loaned.summary(fallback.replacement).is_some()
                && Self::facts_proof_in_plan(
                    &fallback.proof,
                    &self.plan.modules,
                    cursor,
                    &graph.facts.module_by_object,
                    &graph.facts.slot_index,
                );
            if keep {
                let entry = self.counters.manifest_fallbacks[position].clone();
                graph.facts.fallbacks.push(entry);
            } else {
                graph
                    .facts
                    .invalidated_fallbacks
                    .insert((fallback.manifest, fallback.object));
            }
            position += 1;
        }
        graph.facts.index = position;
        if position >= old_len {
            graph.facts.advance(FactsStep::Claims);
        }
        Self::graph_idle(true)
    }

    /// Claims (§1.8): retain the claims over live views with live
    /// bindings, replicating the retain predicate condition by
    /// condition (`declined` is empty and `pending_selection` is `None`
    /// on the conservative path), then prune table conflicts exactly
    /// like the twin. Prune conflicts have no graph refuse row (their
    /// refuse touches history and coverage, outside Install 6-8); the
    /// fixture raises none and G11 guards the history equality.
    pub(super) fn step_facts_claims(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        if graph.pins.loaned_output().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            let after = graph.facts.claims_cursor.clone();
            let range: Vec<(SelectionClaimKey, usize)> = match after {
                None => self
                    .selection_claims
                    .iter()
                    .take(GRAPH_STRIDE)
                    .map(|(key, claim)| (key.clone(), claim.object_path.len()))
                    .collect(),
                Some(after) => self
                    .selection_claims
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, claim)| (key.clone(), claim.object_path.len()))
                    .collect(),
            };
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for (_, path_len) in &range {
                match facts_claim_entry_bound(*path_len).and_then(|per| bytes.checked_add(per)) {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.measure_bytes = bytes;
            if let Some((last, _)) = range.last() {
                graph.facts.claims_cursor = Some(last.clone());
            }
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            let private = self
                .views
                .len()
                .checked_add(self.plan.slots.len())
                .and_then(|n| {
                    n.checked_mul(
                        std::mem::size_of::<plan::AttachKey>()
                            .checked_add(FACTS_TREE_ENTRY_OVERHEAD)?,
                    )
                });
            // Live: the retained claims; private: the live-view and
            // active-key sets. Same total as one reservation.
            let Some(live_lease) = self.facts_reserve(graph, reserve, Some(bytes)) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            graph.facts.claims_cursor = None;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            // Live views, read once instead of per claim per view.
            let views_len = self.views.len();
            let from = graph.facts.index;
            let until = views_len.min(from.saturating_add(GRAPH_STRIDE));
            for view in &self.views[from..until] {
                if view.still_the_same() {
                    graph.facts.live_views.insert(view.id());
                }
            }
            graph.facts.index = until;
            if until >= views_len {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 2 {
            // Active old-plan slot keys: the twin reads the old plan.
            let slots_len = self.plan.slots.len();
            let from = graph.facts.index;
            let until = slots_len.min(from.saturating_add(GRAPH_STRIDE));
            for slot in &self.plan.slots[from..until] {
                if self.plan.is_active(slot.index) {
                    graph.facts.active_keys.insert(plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    });
                }
            }
            graph.facts.index = until;
            if until >= slots_len {
                graph.facts.substep = 3;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 3 {
            let after = graph.facts.claims_cursor.clone();
            let range: Vec<(SelectionClaimKey, SelectionClaim)> = match after {
                None => self
                    .selection_claims
                    .iter()
                    .take(GRAPH_STRIDE)
                    .map(|(key, claim)| (key.clone(), claim.clone()))
                    .collect(),
                Some(after) => self
                    .selection_claims
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, claim)| (key.clone(), claim.clone()))
                    .collect(),
            };
            let loaned = graph
                .pins
                .loaned_output()
                .expect("loaned pins checked above");
            for (key, claim) in &range {
                let Some(binding) = self.selection_bindings.get(&key.binding_id) else {
                    continue;
                };
                let live_view = graph.facts.live_views.contains(&key.view);
                let binding_live = binding.attached
                    && !binding.retired
                    && binding.context.get() == key.context
                    && binding.view == key.view
                    && binding.object == key.hook_owner
                    && self.export_context_owns_view(binding.context, key.view)
                    && loaned
                        .owned_timing_key(binding.object)
                        .is_some_and(|provider| provider == key.provider)
                    && loaned.summary(claim.target.object).is_some()
                    && claim.target.object == key.selected_object
                    && claim.target.file_offset == key.file_offset;
                if live_view && binding_live && graph.facts.active_keys.contains(&claim.target) {
                    graph.facts.claims.insert(key.clone(), claim.clone());
                }
            }
            if let Some((last, _)) = range.last() {
                graph.facts.claims_cursor = Some(last.clone());
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            graph.facts.substep = 4;
            return Self::graph_idle(true);
        }
        // Whole prune, like the twin: conflicts are absent below.
        let _conflicts = prune_selection_table_conflicts(&mut graph.facts.claims);
        graph.facts.advance(FactsStep::Tables);
        Self::graph_idle(true)
    }

    /// Tables (§1.8): retain the tables whose view lives with a provider
    /// module in the rebound set, then admit the active claim tables
    /// over the lowering scratch. Latch mismatches, missing modules and
    /// admission failures drop their claims; admission failures also
    /// queue skips with the legacy subject. The refuse half of those
    /// paths touches history and coverage, outside Install 6-8; the
    /// fixture raises none and G11 guards the history equality. One
    /// active table per credit: admission scans the slot keys.
    pub(super) fn step_facts_tables(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        if graph.pins.loaned_output().is_none() || graph.rebind.modules().is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if !graph.facts.measured {
            let after = graph.facts.tables_cursor.clone();
            let range: Vec<(SelectionTableKey, usize)> = match after {
                None => self
                    .selection_tables
                    .iter()
                    .take(GRAPH_STRIDE)
                    .map(|(key, fact)| {
                        let strings: usize = fact
                            .targets
                            .iter()
                            .map(|target| target.object_path.len())
                            .sum();
                        (key.clone(), strings)
                    })
                    .collect(),
                Some(after) => self
                    .selection_tables
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, fact)| {
                        let strings: usize = fact
                            .targets
                            .iter()
                            .map(|target| target.object_path.len())
                            .sum();
                        (key.clone(), strings)
                    })
                    .collect(),
            };
            let mut bytes = graph.facts.measure_bytes;
            let mut overflow = false;
            for (_, strings) in &range {
                match facts_table_entry_bound(*strings).and_then(|per| bytes.checked_add(per)) {
                    Some(total) => bytes = total,
                    None => overflow = true,
                }
            }
            graph.facts.measure_bytes = bytes;
            if let Some((last, _)) = range.last() {
                graph.facts.tables_cursor = Some(last.clone());
            }
            if overflow {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            let provider = graph
                .rebind
                .modules()
                .map(|modules| modules.len())
                .unwrap_or(0)
                .checked_add(graph.facts.claims.len())
                .and_then(|n| {
                    n.checked_mul(
                        std::mem::size_of::<(ProcessViewId, PinnedTimingKey)>()
                            .checked_add(std::mem::size_of::<PinnedObjectId>())?
                            .checked_add(FACTS_TREE_ENTRY_OVERHEAD)?
                            .checked_add(FACTS_TIMING_KEY_STRINGS)?,
                    )
                });
            // Live: the retained tables plus the admission-skip deque
            // buffer (skips move into the counters at Install; their
            // unbounded reason strings ride pool slack, as before).
            // Private: the provider index plus the dropped-claim buffer.
            // Both buffers may allocate up to twice the reservation.
            let live = graph
                .facts
                .claims
                .len()
                .checked_mul(std::mem::size_of::<Skipped>() * 2)
                .and_then(|buffer| bytes.checked_add(buffer));
            let private = graph
                .facts
                .claims
                .len()
                .checked_mul(std::mem::size_of::<SelectionClaimKey>() * 2)
                .and_then(|buffer| provider.and_then(|index| index.checked_add(buffer)));
            let Some(live_lease) = self.facts_reserve(graph, reserve, live) else {
                return Self::graph_idle(true);
            };
            let Some(private_lease) = self.facts_reserve(graph, reserve, private) else {
                drop(live_lease);
                return Self::graph_idle(true);
            };
            graph.facts.live_storage.push(live_lease);
            graph.facts.storage.push(private_lease);
            graph.facts.table_skips.reserve(graph.facts.claims.len());
            graph.facts.drop_claims.reserve(graph.facts.claims.len());
            graph.facts.measured = true;
            graph.facts.substep = 1;
            graph.facts.index = 0;
            graph.facts.tables_cursor = None;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 1 {
            // Rebound provider objects by (view, timing key). Providers
            // are unique per object, so first-match order is irrelevant.
            let modules = graph.rebind.modules().expect("rebind checked above");
            let from = graph.facts.index;
            let until = modules.len().min(from.saturating_add(GRAPH_STRIDE));
            let loaned = graph
                .pins
                .loaned_output()
                .expect("loaned pins checked above");
            for module in &modules[from..until] {
                if let Some(provider) = loaned.owned_timing_key(module.object) {
                    graph
                        .facts
                        .module_provider_objects
                        .entry((module.scanned.view, provider))
                        .or_insert(module.object);
                }
            }
            graph.facts.index = until;
            if until >= modules.len() {
                graph.facts.substep = 2;
                graph.facts.index = 0;
            }
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 2 {
            let after = graph.facts.tables_cursor.clone();
            let range: Vec<(SelectionTableKey, SelectionTableFact)> = match after {
                None => self
                    .selection_tables
                    .iter()
                    .take(GRAPH_STRIDE)
                    .map(|(key, fact)| (key.clone(), fact.clone()))
                    .collect(),
                Some(after) => self
                    .selection_tables
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, fact)| (key.clone(), fact.clone()))
                    .collect(),
            };
            for (key, fact) in &range {
                let live = graph.facts.live_views.contains(&key.view)
                    && graph
                        .facts
                        .module_provider_objects
                        .contains_key(&(key.view, key.provider.clone()));
                if live {
                    graph.facts.tables.insert(key.clone(), fact.clone());
                }
            }
            if let Some((last, _)) = range.last() {
                graph.facts.tables_cursor = Some(last.clone());
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            graph.facts.substep = 3;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 3 {
            // Whole actives build, like the twin; the loop strides below.
            let active = selection_tables_from_claims(&graph.facts.claims);
            graph.facts.active_tables = active;
            graph.facts.substep = 4;
            return Self::graph_idle(true);
        }
        if graph.facts.substep == 4 {
            let Some((key, table)) = graph.facts.active_tables.pop_first() else {
                graph.facts.substep = 5;
                graph.facts.index = 0;
                return Self::graph_idle(true);
            };
            if graph.facts.tables.get(&key).is_some_and(|known| {
                known.object != table.object
                    || known.file_offset != table.file_offset
                    || !same_selection_target_set(&known.targets, &table.targets)
            }) {
                graph.facts.drop_tables.insert(key);
                return Self::graph_idle(true);
            }
            graph
                .facts
                .tables
                .entry(key.clone())
                .or_insert_with(|| table.clone());
            let object = graph
                .facts
                .module_provider_objects
                .get(&(key.view, key.provider.clone()))
                .copied();
            let module = object.and_then(|object| {
                graph
                    .facts
                    .module_by_object
                    .get(&object)
                    .and_then(|(index, count)| (*count == 1).then_some(*index))
            });
            let Some(module) = module else {
                graph.facts.drop_tables.insert(key);
                return Self::graph_idle(true);
            };
            if !self.facts_ensure_scratch(graph, reserve) {
                // The popped table is requeued so the refusal path and a
                // later retry keep it. Refusal already recorded above.
                graph.facts.active_tables.insert(key, table);
                return Self::graph_idle(true);
            }
            let module_id = self.plan.modules[module].id;
            let g = &mut *graph;
            let facts = &mut g.facts;
            let scratch = facts.scratch.as_mut().expect("scratch ensured above");
            if let Err(reason) =
                scratch.add_selection_table(&self.plan, module_id, table.targets.clone())
            {
                facts.table_skips.push_back(Skipped {
                    subject: "live interface selection".into(),
                    reason,
                });
                facts.drop_tables.insert(key);
            }
            Self::graph_idle(true)
        } else if graph.facts.substep == 5 {
            // Collect the claims whose table key was dropped.
            let after = graph.facts.drop_cursor.clone();
            let range: Vec<SelectionClaimKey> = match after {
                None => graph
                    .facts
                    .claims
                    .keys()
                    .take(GRAPH_STRIDE)
                    .cloned()
                    .collect(),
                Some(after) => graph
                    .facts
                    .claims
                    .range((Excluded(after), Unbounded))
                    .take(GRAPH_STRIDE)
                    .map(|(key, _)| key.clone())
                    .collect(),
            };
            for key in &range {
                if graph.facts.drop_tables.contains(&selection_table_key(key)) {
                    graph.facts.drop_claims.push(key.clone());
                }
            }
            if let Some(last) = range.last() {
                graph.facts.drop_cursor = Some(last.clone());
            }
            if range.len() >= GRAPH_STRIDE {
                return Self::graph_idle(true);
            }
            graph.facts.substep = 6;
            graph.facts.index = 0;
            Self::graph_idle(true)
        } else if graph.facts.substep == 6 {
            let from = graph.facts.index;
            let until = graph
                .facts
                .drop_claims
                .len()
                .min(from.saturating_add(GRAPH_STRIDE));
            let victims: Vec<SelectionClaimKey> = graph.facts.drop_claims[from..until].to_vec();
            for key in &victims {
                graph.facts.claims.remove(key);
            }
            graph.facts.index = until;
            if until >= graph.facts.drop_claims.len() {
                graph.facts.substep = 7;
            }
            Self::graph_idle(true)
        } else {
            // The scratch plan has no strided drain: its maps are private
            // to plan.rs. Dropping it whole matches the twin's rebuilt
            // drop; a plan.rs drain is the followup for strict striding.
            graph.facts.scratch = None;
            graph.facts.scratch_storage = None;
            graph.facts.advance(FactsStep::Done);
            Self::graph_idle(true)
        }
    }

    /// Handoff (§1.6): reserves the retired-file handoff and the installed
    /// backing-lease storage. No files arrive from anywhere else; on a
    /// backing refusal the empty handoff drops as a lease refund.
    pub(super) fn step_graph_handoff(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        let Some(files) = graph.pins.retired_entry_count() else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        let handoff = match RetiredFileHandoff::reserve(files, reserve) {
            Ok(handoff) => handoff,
            Err(_) => {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
        };
        match reserve.reserve(std::mem::size_of::<GraphBacking>() + OWNED_ALLOCATION_PADDING) {
            Ok(storage) => {
                graph.handoff = Some(handoff);
                graph.backing_storage = Some(storage);
                graph.phase = GraphPhase::RemovedCopy;
            }
            Err(_) => {
                drop(handoff);
                self.refuse_graph_before_native(graph);
            }
        }
        Self::graph_idle(true)
    }

    /// RemovedCopy (§1.6): removed plan slots are measured with
    /// `RetainedInputMeasure`, reserved, cloned exact by `SlotCopy` into
    /// an exactly preallocated `removed_rows`, and sealed into
    /// `RetainedRetirementInput`. An empty removal list, or a logical
    /// (Singles) leaf, closes without any copy or native call.
    pub(super) fn step_graph_removed_copy(
        &mut self,
        session: &mut dyn EngineSession,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        let Some(removed) = graph.plan.removed() else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        if removed.is_empty() {
            graph.verdict = Some(Verdict::Closed);
            graph.phase = GraphPhase::Install;
            return Self::graph_idle(true);
        }
        if !session.collected_retirement_is_physical() {
            graph.verdict = Some(Verdict::Closed);
            graph.phase = GraphPhase::Install;
            self.mark_partial(
                "global native retirement",
                "retired links on this kernel are closed by the Session's terminal detach",
            );
            return Self::graph_idle(true);
        }
        if graph.removed_measure.is_none() {
            match RetainedInputMeasure::new(self.plan.slots.len()) {
                Ok(measure) => {
                    graph.removed_measure = Some(measure);
                    graph.removed_index = 0;
                    graph.removed_included = 0;
                }
                Err(_) => {
                    self.refuse_graph_before_native(graph);
                    return Self::graph_idle(true);
                }
            }
        }
        if graph.removed_storage.is_none() {
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let Some(source) = self.plan.slots.get(graph.removed_index) else {
                    break;
                };
                if Self::graph_slot_removed(graph, graph.removed_index, &self.plan.slots) {
                    let done = match graph
                        .removed_measure
                        .as_mut()
                        .expect("the measure is seeded above")
                        .step(source)
                    {
                        Ok(done) => done,
                        Err(_) => {
                            self.refuse_graph_before_native(graph);
                            return Self::graph_idle(true);
                        }
                    };
                    if done {
                        graph.removed_included += 1;
                        graph.removed_index += 1;
                    }
                } else {
                    graph.removed_index += 1;
                }
                leaves += 1;
            }
            if graph.removed_index < self.plan.slots.len() {
                return Self::graph_idle(true);
            }
            let bytes = graph
                .removed_measure
                .as_ref()
                .expect("the measure is seeded above")
                .bytes();
            match reserve.reserve(bytes) {
                Ok(storage) => {
                    graph.removed_storage = Some(storage);
                    graph.removed_rows = Vec::with_capacity(graph.removed_included);
                    graph.removed_copy = Some(SlotCopy::new());
                    graph.removed_index = 0;
                }
                Err(_) => {
                    self.refuse_graph_before_native(graph);
                }
            }
            return Self::graph_idle(true);
        }
        if graph.removed.is_none() {
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let Some(source) = self.plan.slots.get(graph.removed_index) else {
                    break;
                };
                if Self::graph_slot_removed(graph, graph.removed_index, &self.plan.slots) {
                    let cursor = graph.removed_copy.as_mut().expect("the copy opens at seal");
                    if cursor.step(source, &mut graph.removed_rows) {
                        graph.removed_index += 1;
                    }
                } else {
                    graph.removed_index += 1;
                }
                leaves += 1;
            }
            if graph.removed_index < self.plan.slots.len() {
                return Self::graph_idle(true);
            }
            let rows = std::mem::take(&mut graph.removed_rows);
            let storage = graph
                .removed_storage
                .take()
                .expect("the storage is reserved above");
            debug_assert_eq!(
                rows.capacity(),
                rows.len(),
                "removed rows are preallocated exact"
            );
            match RetainedRetirementInput::from_reserved_removed(rows, storage) {
                Ok(removed) => {
                    graph.removed = Some(removed);
                    graph.phase = GraphPhase::NativePrepare;
                }
                Err(refusal) => {
                    let (rows, storage) = refusal.into_removed();
                    graph.removed_rows = rows;
                    graph.removed_storage = Some(storage);
                    self.refuse_graph_before_native(graph);
                }
            }
            return Self::graph_idle(true);
        }
        graph.phase = GraphPhase::NativePrepare;
        Self::graph_idle(true)
    }

    /// Owed ticket cancel (§1.9 Prepare/Begin row): one cancel credit
    /// per service credit until the release answers untouched (the input
    /// comes back) or retained. Shared by NativePrepare and NativeBegin;
    /// the caller stays in its phase while the cancel is owed. An interim
    /// cancel claims no progress; a run that observes no release for the
    /// whole wedge deadline falls through to the post-take incomplete stop.
    pub(super) fn step_native_cancel_owed(
        &mut self,
        session: &mut dyn EngineSession,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        match session.cancel_collected_static_retirement(None, graph.ticket.as_ref(), 1) {
            Ok(progress) => match progress.state {
                CollectedRetirementState::RefusedUntouched(input) => {
                    graph.removed = Some(input);
                    graph.native_cancel_owed = false;
                    self.refuse_graph_native_untouched(graph);
                    Self::graph_idle(true)
                }
                CollectedRetirementState::RefusedRetained => {
                    graph.native_cancel_owed = false;
                    self.refuse_graph_native_retained(
                        graph,
                        "the post-take cancel retained native ownership".into(),
                    );
                    Self::graph_idle(true)
                }
                // Preparing or any other interim state: stay owed without
                // claiming progress. The cancel result carries no
                // release-advancement witness (`used` is unconditionally 1
                // here and the dispose/release sub-phase never surfaces), so
                // no progress was observed. The bound is wall-time: a worker
                // that releases nothing for the whole deadline is wedged, and
                // the run falls through to the existing finite incomplete stop
                // instead of spinning forever.
                _ => {
                    if Self::native_wedge_tripped(&mut graph.native_cancel_since) {
                        // The take happened but the input never came back, so
                        // the cancel failure keeps the Err row below: native
                        // ownership is uncertain, never untouched.
                        graph.native_cancel_owed = false;
                        self.refuse_graph_native_retained(
                            graph,
                            format!(
                                "native cancel observed no release for {}s",
                                GRAPH_NATIVE_POLL_WEDGE_DEADLINE.as_secs()
                            ),
                        );
                        return Self::graph_idle(true);
                    }
                    Self::graph_idle(false)
                }
            },
            Err(error) => {
                graph.native_cancel_owed = false;
                self.refuse_graph_native_retained(graph, error.to_string());
                Self::graph_idle(true)
            }
        }
    }

    /// NativePrepare (§1.6): one native prepare credit. Any progress with
    /// a ticket stores it; `Prepared` advances to NativeBegin. Before the
    /// take, an `Err` cancels once and refuses untouched; after the take,
    /// the ticket cancel runs one credit at a time until it returns the
    /// input (untouched) or retains it. The deferral scan runs first: a
    /// `Split` carries the whole input onward (an empty whole closes
    /// without a native call) and `NoPartial` passes through.
    pub(super) fn step_graph_native_prepare(
        &mut self,
        session: &mut dyn EngineSession,
        q: Option<&CollectedFinishQ>,
        reserve: &SemanticResourceReserver,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        if !graph.deferral_done {
            if graph.removed.is_some() {
                match session.defer_collected_partial_groups(q, &mut graph.removed, reserve, 1) {
                    Ok(DeferralProgress::Yielded) => return Self::graph_idle(false),
                    Ok(DeferralProgress::Scanning) => return Self::graph_idle(true),
                    Ok(DeferralProgress::NoPartial(input)) => {
                        graph.removed = Some(input);
                        graph.deferral_done = true;
                        return Self::graph_idle(true);
                    }
                    Ok(DeferralProgress::Split { whole, .. }) => {
                        graph.partial_deferred = true;
                        graph.deferral_done = true;
                        if whole.removed_is_empty() {
                            drop(whole);
                            graph.removed = None;
                            graph.verdict = Some(Verdict::Closed);
                            graph.phase = GraphPhase::Install;
                            return Self::graph_idle(true);
                        }
                        graph.removed = Some(whole);
                        return Self::graph_idle(true);
                    }
                    Err(error) => {
                        // Before the take: cancel once (result ignored),
                        // refuse untouched, disclose once.
                        if graph.removed.is_some() {
                            let _ = session.cancel_collected_static_retirement(
                                graph.removed.as_ref(),
                                None,
                                1,
                            );
                            self.refuse_graph_native_untouched(graph);
                        } else if graph.ticket.is_some() {
                            // After the take: the ticket cancel starts next
                            // credit (one native call per credit).
                            graph.native_cancel_owed = true;
                        } else {
                            // Defensive: taken but unticketed cannot cancel.
                            self.refuse_graph_native_retained(graph, error.to_string());
                        }
                        return Self::graph_idle(true);
                    }
                }
            }
            graph.deferral_done = true;
        }
        // Owed cancel after a post-take prepare error: one cancel credit
        // at a time until the release answers.
        if graph.native_cancel_owed {
            return self.step_native_cancel_owed(session, graph);
        }
        match session.prepare_collected_static_retirement(q, &mut graph.removed, reserve, 1) {
            Ok(progress) => {
                if let Some(ticket) = progress.ticket {
                    graph.ticket = Some(ticket);
                }
                match progress.state {
                    CollectedRetirementState::Prepared(_) => {
                        graph.phase = GraphPhase::NativeBegin;
                        Self::graph_idle(true)
                    }
                    CollectedRetirementState::RefusedUntouched(input) => {
                        graph.removed = Some(input);
                        self.refuse_graph_native_untouched(graph);
                        Self::graph_idle(true)
                    }
                    CollectedRetirementState::RefusedRetained => {
                        self.refuse_graph_native_retained(
                            graph,
                            "native prepare retained the taken input".into(),
                        );
                        Self::graph_idle(true)
                    }
                    CollectedRetirementState::Yielded => Self::graph_idle(progress.used != 0),
                    // Preparing or any other interim state: stay.
                    _ => Self::graph_idle(true),
                }
            }
            Err(error) => {
                if graph.removed.is_some() {
                    // Before the take: cancel once (result ignored),
                    // refuse untouched, disclose once.
                    let _ =
                        session.cancel_collected_static_retirement(graph.removed.as_ref(), None, 1);
                    self.refuse_graph_native_untouched(graph);
                } else if graph.ticket.is_some() {
                    // After the take: the ticket cancel starts next
                    // credit (one native call per credit).
                    graph.native_cancel_owed = true;
                } else {
                    // Defensive: taken but unticketed cannot cancel.
                    self.refuse_graph_native_retained(graph, error.to_string());
                }
                Self::graph_idle(true)
            }
        }
    }

    /// NativeBegin (§1.6): one native begin credit. `Transferring`
    /// sets mutated and stays; `Pending` advances to NativePoll. A
    /// missing ticket refuses by the mutated flag (defensive: Begin is
    /// only reachable through Prepared). An `Err` before mutation owes
    /// the ticket cancel (§1.9 Begin row), shared with NativePrepare.
    pub(super) fn step_graph_native_begin(
        &mut self,
        session: &mut dyn EngineSession,
        q: Option<&CollectedFinishQ>,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        if graph.native_cancel_owed {
            return self.step_native_cancel_owed(session, graph);
        }
        let Some(ticket) = graph.ticket.as_ref() else {
            if graph.mutated {
                self.refuse_graph_native_retained(graph, "native begin without a ticket".into());
            } else {
                self.refuse_graph_native_untouched(graph);
            }
            return Self::graph_idle(true);
        };
        match session.begin_collected_static_retirement(q, ticket, 1) {
            Ok(progress) => match progress.state {
                CollectedRetirementState::Transferring => {
                    graph.mutated = true;
                    Self::graph_idle(true)
                }
                CollectedRetirementState::Pending => {
                    graph.phase = GraphPhase::NativePoll;
                    Self::graph_idle(true)
                }
                CollectedRetirementState::RefusedUntouched(input) => {
                    graph.removed = Some(input);
                    self.refuse_graph_native_untouched(graph);
                    Self::graph_idle(true)
                }
                CollectedRetirementState::RefusedRetained => {
                    self.refuse_graph_native_retained(
                        graph,
                        "native begin retained the taken input".into(),
                    );
                    Self::graph_idle(true)
                }
                CollectedRetirementState::Yielded => Self::graph_idle(progress.used != 0),
                // Preparing/Prepared or any other interim state: stay.
                _ => Self::graph_idle(true),
            },
            Err(error) => {
                if graph.mutated {
                    self.refuse_graph_native_retained(graph, error.to_string());
                } else if graph.ticket.is_some() {
                    // Before mutation with a ticket: owe the cancel (§1.9
                    // Begin row). The input comes back untouched credit by
                    // credit instead of stranding the native cursor.
                    graph.native_cancel_owed = true;
                } else {
                    let _ = session.cancel_collected_static_retirement(
                        graph.removed.as_ref(),
                        graph.ticket.as_ref(),
                        1,
                    );
                    self.refuse_graph_native_untouched(graph);
                }
                Self::graph_idle(true)
            }
        }
    }

    /// Install (§1.8): the first credit revalidates epoch plus Freeze
    /// scalars (a mismatch after Closed retains, never restarts), then
    /// sinks pins/modules/plan (steps 1-3), chains the old backing
    /// (step 4) and swaps the Facts maps (steps 5-6). Later credits run
    /// skips into counters (step 7, in live row order around the
    /// invalidation disclosure), invalidated modules/fallbacks with the
    /// legacy handling (step 8), the ObjectSkips plan append and the
    /// epoch bump (step 9).
    pub(super) fn step_graph_install(&mut self, graph: &mut CollectedGraph) -> GraphService {
        if graph.install_step == 0 {
            if self.graph_inputs_epoch != graph.epoch
                || self.pinned.revision() != graph.pins_revision
                || self.plan.slots.len() != graph.plan_slots
            {
                self.refuse_graph_after_closed(graph);
                return Self::graph_idle(true);
            }
            // Every sink is ready before the first swap: a later refusal
            // must not leave the pins half-swapped. At install step 0 the
            // plan was never installed, so a present removed list means
            // Ready (a cancelled or unfinished cursor answers None).
            if graph.pins.retired_entry_count().is_none()
                || graph.rebind.modules().is_none()
                || graph.plan.removed().is_none()
                || graph.backing_storage.is_none()
            {
                self.refuse_graph_after_closed(graph);
                return Self::graph_idle(true);
            }
            let pins_backing = match graph.pins.install_ready(&mut self.pinned) {
                Ok(backing) => backing,
                Err(_) => {
                    self.refuse_graph_after_closed(graph);
                    return Self::graph_idle(true);
                }
            };
            // Terminal-only install: swaps committed modules without a
            // held/named refresh. No refresh is owed here — collected
            // Finish releases before the free list (`release_view_id`
            // returns early under `collected_finish_actions`), so no ID
            // is ever reused after this swap and the sets are never
            // read again. If a future caller reuses this installer
            // outside Finish, it must refresh beside the swap.
            let modules_backing = match graph.rebind.install_ready(&mut self.modules) {
                Ok(backing) => backing,
                Err(_) => {
                    self.refuse_graph_after_closed(graph);
                    return Self::graph_idle(true);
                }
            };
            let plan_backing = match graph.plan.swap_ready(&mut self.plan) {
                Ok(backing) => backing,
                Err(_) => {
                    self.refuse_graph_after_closed(graph);
                    return Self::graph_idle(true);
                }
            };
            let Some(backing_storage) = graph.backing_storage.take() else {
                self.refuse_graph_after_closed(graph);
                return Self::graph_idle(true);
            };
            graph.retired_backing = self.graph_backing.replace(Box::new(GraphBacking {
                pins: pins_backing,
                modules: modules_backing,
                plan: plan_backing,
                storage: Some(backing_storage),
                facts: std::mem::take(&mut graph.facts.live_storage),
            }));
            std::mem::swap(&mut graph.facts.claims, &mut self.selection_claims);
            std::mem::swap(&mut graph.facts.tables, &mut self.selection_tables);
            graph.old_claims = std::mem::take(&mut graph.facts.claims);
            graph.old_tables = std::mem::take(&mut graph.facts.tables);
            std::mem::swap(
                &mut graph.facts.corroboration,
                &mut self.counters.corroboration,
            );
            std::mem::swap(
                &mut graph.facts.fallbacks,
                &mut self.counters.manifest_fallbacks,
            );
            graph.old_corroboration = std::mem::take(&mut graph.facts.corroboration);
            graph.old_fallbacks = std::mem::take(&mut graph.facts.fallbacks);
            graph.install_invalidated = !graph.facts.invalidated_modules.is_empty()
                || !graph.facts.invalidated_fallbacks.is_empty();
            graph.installed = true;
            if graph.partial_deferred {
                self.mark_partial(
                    "global native retirement",
                    "physical close deferred to Session cleanup",
                );
            }
            graph.install_step = 1;
            graph.install_index = 0;
            return Self::graph_idle(true);
        }
        match graph.install_step {
            // Step 7, early rows: skip entries into counters with the
            // legacy contains-dedup, in live row order.
            1 => {
                let mut units = 0usize;
                while units < GRAPH_STRIDE {
                    let Some(skip) = graph.facts.skips.pop_front() else {
                        break;
                    };
                    attribution::note(&skip);
                    let pair = (skip.subject.clone(), skip.reason.clone());
                    if graph.facts.dedup.insert(pair) {
                        self.counters.object_skips.push(skip);
                    }
                    units += 1;
                }
                if graph.facts.skips.is_empty() {
                    graph.install_step = 2;
                }
                Self::graph_idle(true)
            }
            // Step 8: invalidated modules/fallbacks with the legacy
            // handling after the retain rows: invalidate, project when
            // nothing is staged, then the evidence disclosure. One
            // credit, like the twin's single call sequence.
            2 => {
                if graph.install_invalidated {
                    let modules = std::mem::take(&mut graph.facts.invalidated_modules);
                    let fallbacks = std::mem::take(&mut graph.facts.invalidated_fallbacks);
                    self.capture_facts
                        .invalidate_discovery_proofs(modules, fallbacks);
                    self.note_facts_mutated();
                    if self.capture_facts.staged.is_none() {
                        self.project_capture_facts();
                    }
                    self.mark_partial(
                        "live discovery evidence",
                        "a late identity collision invalidated prior exact fallback or corroboration evidence",
                    );
                    graph.facts.dedup.insert((
                        "live discovery evidence".to_string(),
                        "a late identity collision invalidated prior exact fallback or corroboration evidence"
                            .to_string(),
                    ));
                }
                graph.install_step = 3;
                graph.install_index = 0;
                Self::graph_idle(true)
            }
            // Step 7, Tables row: queued after the invalidation
            // disclosure, in live row order. Borrows here; the plan
            // append drains the buffer next.
            3 => {
                let len = graph.facts.table_skips.len();
                let from = graph.install_index;
                let until = len.min(from.saturating_add(GRAPH_STRIDE));
                for position in from..until {
                    let skip = graph.facts.table_skips[position].clone();
                    attribution::note(&skip);
                    let pair = (skip.subject.clone(), skip.reason.clone());
                    if graph.facts.dedup.insert(pair) {
                        self.counters.object_skips.push(skip);
                    }
                }
                graph.install_index = until;
                if until >= len {
                    graph.install_step = 4;
                    graph.install_index = 0;
                }
                Self::graph_idle(true)
            }
            // ObjectSkips plan append, first segment: the pre-deduped
            // Facts delta. No contains check: Facts deduped it against
            // the cursor plan the swap just installed.
            4 => {
                let mut units = 0usize;
                while units < GRAPH_STRIDE {
                    let Some(skip) = graph.facts.plan_skipped.pop_front() else {
                        break;
                    };
                    self.plan.skipped.push(skip);
                    units += 1;
                }
                if graph.facts.plan_skipped.is_empty() {
                    graph.install_step = 5;
                }
                Self::graph_idle(true)
            }
            // ObjectSkips plan append, second segment: the invalidation
            // disclosure, in live row order.
            5 => {
                if graph.install_invalidated
                    && graph.facts.plan_dedup.insert((
                        "live discovery evidence".to_string(),
                        "a late identity collision invalidated prior exact fallback or corroboration evidence"
                            .to_string(),
                    ))
                {
                    self.plan.skipped.push(Skipped {
                        subject: "live discovery evidence".into(),
                        reason: "a late identity collision invalidated prior exact fallback or corroboration evidence"
                            .into(),
                    });
                }
                graph.install_step = 6;
                Self::graph_idle(true)
            }
            // ObjectSkips plan append, last segment: the Tables-row
            // skips, in live row order.
            6 => {
                let mut units = 0usize;
                while units < GRAPH_STRIDE {
                    let Some(skip) = graph.facts.table_skips.pop_front() else {
                        break;
                    };
                    let pair = (skip.subject.clone(), skip.reason.clone());
                    if graph.facts.plan_dedup.insert(pair) {
                        self.plan.skipped.push(skip);
                    }
                    units += 1;
                }
                if graph.facts.table_skips.is_empty() {
                    graph.install_step = 7;
                }
                Self::graph_idle(true)
            }
            // Step 9: the epoch bump, then Consume.
            _ => {
                self.note_graph_inputs_mutated();
                graph.phase = GraphPhase::Consume;
                Self::graph_idle(true)
            }
        }
    }

    /// NativePoll (§1.6): one native poll credit. `Pending` stays without
    /// claiming progress; a run that observes no retirement progress for
    /// the whole wedge deadline falls through to the finite incomplete
    /// stop (§1.9). `Closed` splits the input into removed rows plus
    /// storage, records the verdict and installs. A missing ticket refuses
    /// by the mutated flag (defensive).
    pub(super) fn step_graph_native_poll(
        &mut self,
        session: &mut dyn EngineSession,
        q: Option<&CollectedFinishQ>,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        let Some(ticket) = graph.ticket.as_ref() else {
            if graph.mutated {
                self.refuse_graph_native_retained(graph, "native poll without a ticket".into());
            } else {
                self.refuse_graph_native_untouched(graph);
            }
            return Self::graph_idle(true);
        };
        match session.poll_collected_static_retirement(q, ticket, 1) {
            Ok(progress) => match progress.state {
                CollectedRetirementState::Pending => {
                    // A stay-Pending poll claims no progress: the poll
                    // result carries no batch-advancement witness (`used`
                    // is unconditionally 1 here and the batch index never
                    // surfaces), so no progress was observed. The bound is
                    // wall-time: a worker that releases nothing for the
                    // whole deadline is wedged, and the run falls through
                    // to the existing finite incomplete stop instead of
                    // spinning forever.
                    if Self::native_wedge_tripped(&mut graph.native_poll_since) {
                        // NativePoll is reachable only after native
                        // mutation; the unmutated shape mirrors the Err row
                        // below defensively.
                        if graph.mutated {
                            self.refuse_graph_native_retained(
                                graph,
                                format!(
                                    "native poll observed no retirement progress for {}s",
                                    GRAPH_NATIVE_POLL_WEDGE_DEADLINE.as_secs()
                                ),
                            );
                        } else {
                            let _ = session.cancel_collected_static_retirement(
                                graph.removed.as_ref(),
                                graph.ticket.as_ref(),
                                1,
                            );
                            self.refuse_graph_native_untouched(graph);
                        }
                        return Self::graph_idle(true);
                    }
                    Self::graph_idle(false)
                }
                CollectedRetirementState::Closed(input) => {
                    // Closed splits the input back into rows plus storage:
                    // Reclaim step 3 drains the rows strided, so nothing of
                    // removal size rides whole to Done.
                    debug_assert!(graph.removed_rows.is_empty());
                    debug_assert!(graph.removed_storage.is_none());
                    let (rows, storage) = input.into_removed();
                    graph.removed_rows = rows;
                    graph.removed_storage = Some(storage);
                    graph.verdict = Some(Verdict::Closed);
                    graph.phase = GraphPhase::Install;
                    Self::graph_idle(true)
                }
                CollectedRetirementState::RefusedUntouched(input) => {
                    graph.removed = Some(input);
                    self.refuse_graph_native_untouched(graph);
                    Self::graph_idle(true)
                }
                CollectedRetirementState::RefusedRetained => {
                    self.refuse_graph_native_retained(
                        graph,
                        "native poll retained the taken input".into(),
                    );
                    Self::graph_idle(true)
                }
                CollectedRetirementState::Yielded => Self::graph_idle(progress.used != 0),
                // Preparing/Prepared/Transferring or any other interim
                // state: stay.
                _ => Self::graph_idle(true),
            },
            Err(error) => {
                if graph.mutated {
                    self.refuse_graph_native_retained(graph, error.to_string());
                } else {
                    let _ = session.cancel_collected_static_retirement(
                        graph.removed.as_ref(),
                        graph.ticket.as_ref(),
                        1,
                    );
                    self.refuse_graph_native_untouched(graph);
                }
                Self::graph_idle(true)
            }
        }
    }

    /// Consume (§1.7): retires the selected views and rejected keys
    /// through the legacy effects. Step 0 closes ExpectedRemoval
    /// binding coverage (strided); step 1 retires one view row per
    /// credit; step 2 drops the rejected keys (strided); step 3
    /// finalizes, then Reclaim. Publication stays quiet until Done.
    pub(super) fn step_graph_consume(
        &mut self,
        session: &mut dyn EngineSession,
        collect: &mut DiscoveryCollector<'_>,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        match graph.consume.step {
            // Bindings: close ExpectedRemoval coverage, strided.
            0 => {
                use std::ops::Bound::{Excluded, Unbounded};
                let mut leaves = 0;
                while leaves < GRAPH_STRIDE {
                    let next = match graph.consume.after_binding {
                        None => self.selection_bindings.first_key_value().map(|(id, _)| *id),
                        Some(after) => self
                            .selection_bindings
                            .range((Excluded(after), Unbounded))
                            .next()
                            .map(|(id, _)| *id),
                    };
                    let Some(id) = next else { break };
                    graph.consume.after_binding = Some(id);
                    let selected =
                        self.selection_bindings.get(&id).is_some_and(|binding| {
                            graph.selection.as_ref().is_some_and(|selection| {
                                selection.retired().contains(&binding.view)
                            }) && self.retirement_intents.get(&binding.view)
                                == Some(&RetirementCause::ExpectedRemoval)
                        });
                    if selected && let Some(binding) = self.selection_bindings.get_mut(&id) {
                        binding.coverage.close_naturally();
                    }
                    leaves += 1;
                }
                let done = match graph.consume.after_binding {
                    None => true,
                    Some(after) => self
                        .selection_bindings
                        .range((Excluded(after), Unbounded))
                        .next()
                        .is_none(),
                };
                if done {
                    graph.consume.step = 1;
                    graph.consume.after_view = None;
                }
                Self::graph_idle(true)
            }
            // Views: one row per credit.
            1 => self.step_graph_consume_view(session, collect, graph),
            // Rejected keys: drop, strided.
            2 => {
                use std::ops::Bound::{Excluded, Unbounded};
                let mut leaves = 0;
                while leaves < GRAPH_STRIDE {
                    let next = match graph.consume.after_key {
                        None => graph
                            .selection
                            .as_ref()
                            .and_then(|selection| selection.rejected().first().copied()),
                        Some(after) => graph.selection.as_ref().and_then(|selection| {
                            selection
                                .rejected()
                                .range((Excluded(after), Unbounded))
                                .next()
                                .copied()
                        }),
                    };
                    let Some(key) = next else { break };
                    graph.consume.after_key = Some(key);
                    self.pending_rejected_keys.remove(&key);
                    leaves += 1;
                }
                let done = match graph.consume.after_key {
                    None => true,
                    Some(after) => graph.selection.as_ref().is_some_and(|selection| {
                        selection
                            .rejected()
                            .range((Excluded(after), Unbounded))
                            .next()
                            .is_none()
                    }),
                };
                if done {
                    graph.consume.step = 3;
                }
                Self::graph_idle(true)
            }
            // Finalize, then Reclaim.
            _ => {
                self.finalize_expected_target_exit();
                graph.phase = GraphPhase::Reclaim;
                Self::graph_idle(true)
            }
        }
    }

    /// One Consume view row (§1.7): a causeless view drops from pending
    /// retirements; a caused view runs one loader-retire call (the row
    /// repeats across credits until the view's contexts complete — one
    /// Finish action cannot clear two terminal journals in one credit)
    /// and then the legacy removal effects. A row error restores the
    /// graph at its Consume position (§1.9).
    pub(super) fn step_graph_consume_view(
        &mut self,
        session: &mut dyn EngineSession,
        collect: &mut DiscoveryCollector<'_>,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        let next = match graph.consume.after_view {
            None => graph
                .selection
                .as_ref()
                .and_then(|selection| selection.retired().first().copied()),
            Some(after) => graph.selection.as_ref().and_then(|selection| {
                selection
                    .retired()
                    .range((Excluded(after), Unbounded))
                    .next()
                    .copied()
            }),
        };
        let Some(view) = next else {
            // Views exhausted: reject leftover handoffs once (always
            // empty at Q — no record dispatch fills them), then drop
            // the rejected keys.
            let mut closure = PauseClosure::new(false);
            self.reject_terminal_selection_handoffs(Vec::new(), &mut closure);
            graph.consume.step = 2;
            graph.consume.after_key = None;
            return Self::graph_idle(true);
        };
        let Some(cause) = self.retirement_intents.get(&view).copied() else {
            // No intent (pending before Q): only the pending entry drops.
            self.pending_retirements.remove(&view);
            graph.consume.after_view = Some(view);
            return Self::graph_idle(true);
        };
        let mut handoffs = TerminalSelectionHandoffs::new();
        let mut additions = false;
        let mut closure = PauseClosure::new(false);
        let retired = self.retire_loader_contexts(
            view,
            &mut handoffs,
            session,
            &mut additions,
            &mut graph.consume.pending_views,
            collect,
            &mut closure,
        );
        // Findings merge back into the persistent intents, as legacy does.
        for (found, found_cause) in std::mem::take(&mut graph.consume.pending_views) {
            self.retirement_intents
                .entry(found)
                .and_modify(|current| {
                    current.merge(found_cause);
                })
                .or_insert(found_cause);
        }
        let complete = match retired {
            Ok((_, complete)) => complete,
            Err(error) => {
                self.fail_graph_consume_row(graph, error);
                return Self::graph_idle(true);
            }
        };
        if !complete {
            return Self::graph_idle(true);
        }
        let mut service = Self::graph_idle(true);
        if cause == RetirementCause::GenerationLost && matches!(self.scope, Scope::Pid(_)) {
            service.named_generation_lost = true;
        }
        self.retirement_intents.remove(&view);
        self.ready_expected_removals.remove(&view);
        if cause == RetirementCause::ExpectedRemoval {
            self.close_cgroup_admission_at_removal(view);
            self.settle_leader_exits_at_removal([view]);
            if let Some(index) = self.views.iter().position(|owner| owner.id() == view) {
                // Never at Q: no ended-PID proof is taken here.
                let owner = self.views.remove(index);
                self.note_ended_loader_origin(&owner);
            }
            self.release_view_id(view);
            self.scan_inputs.remove(&view);
            self.arm_expected_target_exit(view);
        }
        // Last: the pending entry drops only after every effect lands.
        self.pending_retirements.remove(&view);
        graph.consume.after_view = Some(view);
        service
    }

    /// Reclaim (§1.6): one sub-stage per credit, each up to `GRAPH_STRIDE`
    /// leaves: the plan cursor, the rebind cursor against the installed
    /// pins, the pins cursor, the removed/claim/table/raw leftovers, and
    /// finally the retired backing — then Done. A cursor refusal forgets
    /// the unprovable graph (§1.9) while Finish continues.
    pub(super) fn step_graph_reclaim(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        loop {
            match graph.reclaim_step {
                0 => match graph.plan.reclaim(GRAPH_STRIDE) {
                    Ok(GraphStep::Ready) => {
                        graph.reclaim_step = 1;
                        return Self::graph_idle(true);
                    }
                    Ok(GraphStep::Advanced) => return Self::graph_idle(true),
                    Ok(GraphStep::Yielded) => return Self::graph_idle(false),
                    Err(error) => {
                        self.forget_graph_reclaim(graph, format!("{error:?}"));
                        return Self::graph_idle(true);
                    }
                },
                1 => {
                    let handoff = match graph.handoff.as_mut() {
                        Some(handoff) => handoff,
                        None => {
                            self.forget_graph_reclaim(
                                graph,
                                "reclaim without a retired-file handoff".into(),
                            );
                            return Self::graph_idle(true);
                        }
                    };
                    match graph.rebind.reclaim_installed(
                        &mut graph.pins,
                        &self.pinned,
                        handoff,
                        reserve,
                        GRAPH_STRIDE,
                    ) {
                        Ok(GraphStep::Ready) => {
                            graph.reclaim_step = 2;
                            return Self::graph_idle(true);
                        }
                        Ok(GraphStep::Advanced) => return Self::graph_idle(true),
                        Ok(GraphStep::Yielded) => return Self::graph_idle(false),
                        Err(error) => {
                            self.forget_graph_reclaim(graph, format!("{error:?}"));
                            return Self::graph_idle(true);
                        }
                    }
                }
                2 => {
                    let handoff = match graph.handoff.as_mut() {
                        Some(handoff) => handoff,
                        None => {
                            self.forget_graph_reclaim(
                                graph,
                                "reclaim without a retired-file handoff".into(),
                            );
                            return Self::graph_idle(true);
                        }
                    };
                    let selection = match graph.selection.as_ref() {
                        Some(selection) => selection,
                        None => {
                            self.forget_graph_reclaim(
                                graph,
                                "reclaim without a sealed selection".into(),
                            );
                            return Self::graph_idle(true);
                        }
                    };
                    match graph.pins.reclaim_installed(
                        &self.pinned,
                        selection,
                        handoff,
                        reserve,
                        GRAPH_STRIDE,
                    ) {
                        Ok(GraphStep::Ready) => {
                            graph.reclaim_step = 3;
                            return Self::graph_idle(true);
                        }
                        Ok(GraphStep::Advanced) => return Self::graph_idle(true),
                        Ok(GraphStep::Yielded) => return Self::graph_idle(false),
                        Err(error) => {
                            self.forget_graph_reclaim(graph, format!("{error:?}"));
                            return Self::graph_idle(true);
                        }
                    }
                }
                3 => {
                    if graph.removed_rows.is_empty() {
                        graph.reclaim_step = 4;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.removed_rows.pop().is_none() {
                            break;
                        }
                    }
                    if graph.removed_rows.is_empty() {
                        graph.reclaim_step = 4;
                    }
                    return Self::graph_idle(true);
                }
                4 => {
                    if graph.old_claims.is_empty() {
                        graph.reclaim_step = 5;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.old_claims.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.old_claims.is_empty() {
                        graph.reclaim_step = 5;
                    }
                    return Self::graph_idle(true);
                }
                5 => {
                    if graph.old_tables.is_empty() {
                        graph.reclaim_step = 6;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.old_tables.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.old_tables.is_empty() {
                        graph.reclaim_step = 6;
                    }
                    return Self::graph_idle(true);
                }
                6 => {
                    if graph.raw_rows.is_empty() {
                        graph.reclaim_step = 7;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.raw_rows.pop().is_none() {
                            break;
                        }
                    }
                    if graph.raw_rows.is_empty() {
                        graph.reclaim_step = 7;
                    }
                    return Self::graph_idle(true);
                }
                // T5 leaves: swapped-out corroboration/fallbacks plus the
                // Facts index and dedup sets, one stride per credit.
                7 => {
                    if graph.old_corroboration.is_empty() {
                        graph.reclaim_step = 8;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.old_corroboration.pop().is_none() {
                            break;
                        }
                    }
                    if graph.old_corroboration.is_empty() {
                        graph.reclaim_step = 8;
                    }
                    return Self::graph_idle(true);
                }
                8 => {
                    if graph.old_fallbacks.is_empty() {
                        graph.reclaim_step = 9;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.old_fallbacks.pop().is_none() {
                            break;
                        }
                    }
                    if graph.old_fallbacks.is_empty() {
                        graph.reclaim_step = 9;
                    }
                    return Self::graph_idle(true);
                }
                9 => {
                    if graph.facts.dedup.is_empty() {
                        graph.reclaim_step = 10;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.dedup.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.dedup.is_empty() {
                        graph.reclaim_step = 10;
                    }
                    return Self::graph_idle(true);
                }
                10 => {
                    if graph.facts.plan_dedup.is_empty() {
                        graph.reclaim_step = 11;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.plan_dedup.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.plan_dedup.is_empty() {
                        graph.reclaim_step = 11;
                    }
                    return Self::graph_idle(true);
                }
                11 => {
                    if graph.facts.module_by_object.is_empty() {
                        graph.reclaim_step = 12;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.module_by_object.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.module_by_object.is_empty() {
                        graph.reclaim_step = 12;
                    }
                    return Self::graph_idle(true);
                }
                12 => {
                    if graph.facts.module_objects.is_empty() {
                        graph.reclaim_step = 13;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.module_objects.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.module_objects.is_empty() {
                        graph.reclaim_step = 13;
                    }
                    return Self::graph_idle(true);
                }
                13 => {
                    if graph.facts.live_views.is_empty() {
                        graph.reclaim_step = 14;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.live_views.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.live_views.is_empty() {
                        graph.reclaim_step = 14;
                    }
                    return Self::graph_idle(true);
                }
                14 => {
                    if graph.facts.module_provider_objects.is_empty() {
                        graph.reclaim_step = 15;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.module_provider_objects.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.module_provider_objects.is_empty() {
                        graph.reclaim_step = 15;
                    }
                    return Self::graph_idle(true);
                }
                15 => {
                    if graph.facts.slot_index.is_empty() {
                        graph.reclaim_step = 16;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.slot_index.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.slot_index.is_empty() {
                        graph.reclaim_step = 16;
                    }
                    return Self::graph_idle(true);
                }
                16 => {
                    if graph.facts.active_keys.is_empty() {
                        graph.reclaim_step = 17;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.active_keys.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.active_keys.is_empty() {
                        graph.reclaim_step = 17;
                    }
                    return Self::graph_idle(true);
                }
                17 => {
                    if graph.facts.drop_tables.is_empty() {
                        graph.reclaim_step = 18;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.drop_tables.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.drop_tables.is_empty() {
                        graph.reclaim_step = 18;
                    }
                    return Self::graph_idle(true);
                }
                // The sealed selection is dead after the pins reclaim
                // (step 2); it drops in its own step instead of whole at
                // Done. Strided draining needs a selection drain API.
                18 => {
                    graph.selection = None;
                    graph.reclaim_step = 19;
                    return Self::graph_idle(true);
                }
                _ => {
                    drop(graph.retired_backing.take());
                    graph.phase = GraphPhase::Done;
                    return Self::graph_idle(true);
                }
            }
        }
    }

    /// Takes the frame's fresh-blocked flag for the scheduler: a set flag
    /// schedules backlog service instead of a full sleep, then clears.
    pub(crate) fn take_frame_fresh_blocked(&mut self) -> bool {
        std::mem::replace(&mut self.frame_fresh_blocked, false)
    }

    /// Notes the current held occupancy (pending plus terminal plus the
    /// batch's in-flight records) into the diagnostic high-water mark.
    pub(super) fn note_discovery_held_high_water(&mut self, in_flight: usize) {
        let held = self.discovery_held_len().saturating_add(in_flight);
        self.discovery_held_high_water = self.discovery_held_high_water.max(held);
    }

    pub(crate) fn service_backlog_quantum(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<BacklogOutcome> {
        self.note_graph_inputs_mutated();
        self.with_live_frame(|engine| engine.service_backlog_quantum_inner(session))
    }

    pub(super) fn service_backlog_quantum_inner(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<BacklogOutcome> {
        if self.module_only_active() {
            // Module-only backlog service is a quiet no-op: nothing is
            // pulled, dispatched or scanned between frames. The next
            // frame batch drains and drops whatever staged instead.
            return Ok(BacklogOutcome {
                changed: false,
                progressed: false,
                pending: false,
            });
        }
        // The backlog quantum owns its pass budget like a batch: its record
        // dispatch scans loader views, so a quantum after a spent tick files
        // false loud gaps without this reset.
        self.begin_teardown_pass();
        if self.pending_global_retirement.is_some() || self.global_retirement_frame_owed {
            // Deferring mutation does not defer absolute producer-loss reads.
            self.update_counter_snapshot(session)?;
            let outcome = self
                .poll_global_retirement_barrier(session)
                .map(|(_, outcome)| outcome)
                .unwrap_or(BacklogOutcome {
                    changed: false,
                    progressed: false,
                    pending: true,
                });
            self.publish_batch_tail(false)?;
            return Ok(outcome);
        }
        let passes_before = self.pressure_service_passes;
        let staged_before = session.staged_discovery_len();
        let retained_before = self
            .pending_discovery_records
            .len()
            .saturating_add(staged_before);
        // The frame's fresh-blocked latch is one backlog opportunity, not
        // a standing order: take it now so a later pending check reads
        // the queues, and the pass below re-latches nothing. A pass that
        // re-armed on every non-empty pull would zero-sleep against a
        // sustained producer instead of returning to the readiness wait.
        let fresh_was_blocked = self.take_frame_fresh_blocked();
        // Retained FIFO first: pending records, then staged transfers
        // plus fresh room. Nothing to do is a quiet outcome, not work.
        if !fresh_was_blocked
            && !self.pressure_rotation_pending
            && self.pending_discovery_records.is_empty()
            && staged_before == 0
        {
            return Ok(BacklogOutcome {
                changed: false,
                progressed: false,
                pending: false,
            });
        }
        let mut malformed = 0u64;
        // Work charges accrue only at an item's first accounting boundary:
        // a pending-take replay was charged by its original batch, so only
        // a fresh pull (staged transfers plus new ring reads, neither
        // charged before) charges here.
        let mut fresh_records = 0usize;
        let queued: Vec<QueuedDiscoveryRecord> = if self.pending_discovery_records.is_empty() {
            // Staged transfers plus fresh room: staged pops move their
            // permits without reserving, and only fresh ring reads
            // consume the shared allowance. A latch-only pass pulls
            // fresh room the frame could not reach; an empty pull is a
            // quiet pass, not a re-latch.
            let budget = Cell::new(self.shared_allowance_remaining(session, 0));
            // Never-stop: a transport failure applies the pulled prefix
            // with a gap instead of aborting the backlog pass.
            let (pulled, pulled_malformed) = match Self::collect_discovery_records_budgeted(
                session,
                &budget,
                LIVE_DISCOVERY_DRAIN_QUANTUM,
            ) {
                Ok((pulled, pulled_malformed, _)) => (pulled, pulled_malformed),
                Err(error) => {
                    let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                    let pulled = incomplete.records;
                    let pulled_malformed = incomplete.malformed;
                    self.mark_deferral(
                        "live discovery transport",
                        skip_dedup::DeferralReason::TransportUnavailable {
                            records: pulled.len(),
                            malformed: pulled_malformed,
                        },
                    );
                    (pulled, pulled_malformed)
                }
            };
            malformed = pulled_malformed;
            fresh_records = pulled.len();
            pulled
                .into_iter()
                .map(|record| QueuedDiscoveryRecord {
                    record,
                    terminal_owner: None,
                    terminal_exports: Vec::new(),
                })
                .collect()
        } else {
            let take = self
                .pending_discovery_records
                .len()
                .min(LIVE_DISCOVERY_DRAIN_QUANTUM);
            self.pending_discovery_records.drain(..take).collect()
        };
        self.charge_discovery_drain(fresh_records, malformed);
        // A backlog pass is never pause-owned: nothing here was handed to
        // a pause stop, and no stale pause-held set survives into it.
        self.held_records = BTreeSet::new();
        self.record_malformed_discovery(malformed);
        let rest_len = self.pending_discovery_records.len();
        let mut queued = match begin_discovery_batch(queued, self.update_counter_snapshot(session))
        {
            Ok(records) => records,
            Err((error, records)) => {
                // Counter authority failed: the quantum waits at the head
                // of the queue, in order, for the next opportunity.
                self.prepend_pending_records(records);
                return Err(error);
            }
        };
        let retained_pids: BTreeSet<_> = self.views.iter().map(ProcessView::pid).collect();
        self.prune_group_last_records(&retained_pids);
        self.note_session_probe_scope(session);
        // hg#2: seed the full in-hand vec before the extraction below
        // splits it; inline retained-pid exits never join the deferred
        // subset, so seeding after the split would miss them.
        self.preseed_exit_order_ledger(&queued);
        let mut deferred_exits = Vec::new();
        if self.admits_generations() {
            deferred_exits.extend(queued.extract_if(.., |queued| {
                let record = &queued.record;
                // 6.14 Option A: kind 7 defers like kind 6, so
                // admission and coalescing see it in the same pass.
                matches!(
                    record.kind,
                    DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
                ) && !retained_pids.contains(&((record.pid_tgid >> 32) as u32))
            }));
        }
        // The deferred exits above stay owned beside the queue while the
        // nested pulls run: they count against the budget they share.
        let nested_budget = Cell::new(self.shared_allowance_remaining(
            session,
            queued.len().saturating_add(deferred_exits.len()),
        ));
        let mut collect =
            |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
        let mut additions_allowed = true;
        let mut closure = PauseClosure::new(malformed == 0);
        let mut pending_views = PendingViewRetirements::new();
        let leader_exit_assessments = self.pending_leader_exit_views.clone();
        self.settle_leader_exit_assessments(
            &leader_exit_assessments,
            &mut pending_views,
            &mut additions_allowed,
            &mut closure,
        );
        let mut changed = self.process_discovery_records(
            session,
            &mut queued,
            &mut pending_views,
            &mut additions_allowed,
            &mut collect,
            &mut closure,
        )?;
        // Leftovers rejoin ahead of the unserviced rest (they were pulled
        // earlier), except behind a held prefix the rotation restores
        // below: the diverted stash stays adjacent to its parked prefix
        // (episode atomicity, as in frames) with the rest after it.
        let mut front_inserted = 0usize;
        if self.pressure_service_passes != passes_before {
            // One selected transaction per opportunity: the deferred tail
            // waits for the next one instead of running a second pass.
            queued.extend(deferred_exits);
            if self.pressure_rotation_pending || self.frame_deferred {
                self.pending_discovery_records.extend(queued);
            } else {
                front_inserted = queued.len();
                self.prepend_pending_records(queued);
            }
        } else {
            queued.extend(deferred_exits);
            if !queued.is_empty() {
                changed |= self.process_discovery_records(
                    session,
                    &mut queued,
                    &mut pending_views,
                    &mut additions_allowed,
                    &mut collect,
                    &mut closure,
                )?;
            }
            front_inserted = queued.len();
            self.prepend_pending_records(queued);
        }
        // A re-park or a frame deferral appended behind the rest of the
        // queue; restore FIFO order with the held prefix first.
        if self.pressure_rotation_pending
            || self.frame_deferred
            || self.pending_global_retirement.is_some()
        {
            let mut held = self
                .pending_discovery_records
                .split_off(rest_len.saturating_add(front_inserted));
            held.extend(std::mem::take(&mut self.pending_discovery_records));
            self.pending_discovery_records = held;
        }
        // Publish exactly like a frame batch: an accepted plan change
        // resyncs consumers synchronously; a quiet pass only bumps the
        // tail-skip counter. Retirement intents queued above persist in
        // engine state for the next frame's ordinary tick — the pass
        // yields instead of running it.
        self.publish_batch_tail(changed)?;
        // Forward movement only: fresh acquisition, retained shrinkage
        // through dispatch, a selected attempt, or a state change. A take
        // or pull shed back whole shrinks nothing and acquires nothing
        // settled, so it correctly reports no progress.
        let retained_after = self
            .pending_discovery_records
            .len()
            .saturating_add(session.staged_discovery_len());
        let progressed = changed
            || self.pressure_service_passes != passes_before
            || fresh_records != 0
            || malformed != 0
            || retained_after < retained_before;
        Ok(BacklogOutcome {
            changed,
            progressed,
            pending: self.discovery_backlog_pending(session.staged_discovery_len()),
        })
    }
}

/// Installed backing of one completed graph (T4b Install step 4).
#[allow(dead_code)] // Consumed by T4b.
pub(super) struct GraphBacking {
    pub(super) pins: InstalledPinsBacking,
    pub(super) modules: InstalledModulesBacking,
    pub(super) plan: plan::InstalledPlanBacking,
    pub(super) storage: Option<ResourceLease>,
    /// Leases paying for the Facts maps Install made live (claims,
    /// tables, corroboration, fallbacks, skips). Charged while this
    /// backing is canonical; released when the retired handoff reclaims.
    pub(super) facts: Vec<ResourceLease>,
}

/// Raw scanned-module copy cursor (§1.6): exact-capacity clone of one
/// `ScannedModule` per stepped pass. Every `Vec`/`String` is built with
/// `with_capacity(source.len())`; each step clones one element (export,
/// interface, entry, skip) or up to 4096 null entries. The cursor resets
/// between modules.
pub(super) struct ScannedModuleCopy {
    pub(super) table: usize,
    pub(super) item: usize,
    pub(super) stage: u8,
}

impl ScannedModuleCopy {
    pub(super) fn new() -> Self {
        Self {
            table: 0,
            item: 0,
            stage: 0,
        }
    }

    /// Copies one leaf unit of `source` into `rows`, appending the
    /// destination shell row on the first step. Returns true when the
    /// module is fully copied, resetting for the next module.
    pub(super) fn step(&mut self, source: &ScannedModule, rows: &mut Vec<ScannedModule>) -> bool {
        match self.stage {
            // Base shell: scalars plus exact-capacity vectors.
            0 => {
                rows.push(ScannedModule {
                    // The copy is the same observation: attempt-ness
                    // travels with it (unlike finished-ness, which a
                    // partial copy cannot claim).
                    table_decode_attempted: source.table_decode_attempted,
                    // The copy inherits the observation's key-global
                    // proof (like its mapped identity below).
                    key_is_identity: source.key_is_identity,
                    module_hint: source.module_hint.clone(),
                    mapped_identity: source.mapped_identity,
                    view: source.view,
                    mount_namespace: source.mount_namespace,
                    key: source.key,
                    double_loaded: source.double_loaded,
                    same_file_loads: source.same_file_loads,
                    pre_copy_up: source.pre_copy_up,
                    path: exact_owned_string(&source.path),
                    tables_scan_finished: false,
                    // The decode stop verdict travels: it is the source
                    // observation's own stop/exhaustion/refusal verdict,
                    // not a claim about this copy's completeness.
                    tables_decode_stopped: source.tables_decode_stopped,
                    decoder_abi: source.decoder_abi,
                    exports: Vec::with_capacity(source.exports.len()),
                    tables: Vec::with_capacity(source.tables.len()),
                    interfaces: Vec::with_capacity(source.interfaces.len()),
                });
                self.item = 0;
                self.stage = 1;
                false
            }
            // Exports, one per step.
            1 => {
                if let Some(text) = source.exports.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .exports
                        .push(exact_owned_string(text));
                    self.item += 1;
                    false
                } else {
                    self.item = 0;
                    self.stage = 2;
                    false
                }
            }
            // Interfaces, one per step.
            2 => {
                if let Some(face) = source.interfaces.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .interfaces
                        .push(ScannedInterface {
                            index: face.index,
                            name_class: face.name_class,
                            name_lossy: face
                                .name_lossy
                                .as_ref()
                                .map(|name| exact_owned_string(name)),
                            name_private: face.name_private.as_ref().map(|bytes| {
                                let mut owned = Vec::with_capacity(bytes.len());
                                owned.extend_from_slice(bytes);
                                owned
                            }),
                            flags: face.flags,
                            table: face.table,
                        });
                    self.item += 1;
                    false
                } else {
                    self.table = 0;
                    self.stage = 3;
                    false
                }
            }
            // Table shell.
            3 => {
                if let Some(table) = source.tables.get(self.table) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .tables
                        .push(ScannedTable {
                            version: table.version,
                            walk: table.walk,
                            entries: Vec::with_capacity(table.entries.len()),
                            null_entries: Vec::with_capacity(table.null_entries.len()),
                            unpinned: Vec::with_capacity(table.unpinned.len()),
                            address: table.address,
                            file_offset: table.file_offset,
                            live_return: table.live_return,
                            manifest_supported: table.manifest_supported,
                            extension_impossible: table.extension_impossible,
                        });
                    self.item = 0;
                    self.stage = 4;
                    false
                } else {
                    self.table = 0;
                    self.item = 0;
                    self.stage = 0;
                    true
                }
            }
            // Entries, one per step.
            4 => {
                let table = source
                    .tables
                    .get(self.table)
                    .expect("the table shell is pushed at stage 3");
                if let Some(entry) = table.entries.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .tables
                        .last_mut()
                        .expect("the table shell is pushed at stage 3")
                        .entries
                        .push(ScannedEntry {
                            name: entry.name,
                            object: entry.object,
                            object_path: exact_owned_string(&entry.object_path),
                            file_offset: entry.file_offset,
                        });
                    self.item += 1;
                    false
                } else {
                    self.item = 0;
                    self.stage = 5;
                    false
                }
            }
            // Null entries, up to 4096 per step.
            5 => {
                let table = source
                    .tables
                    .get(self.table)
                    .expect("the table shell is pushed at stage 3");
                let end = (self.item + 4096).min(table.null_entries.len());
                rows.last_mut()
                    .expect("the shell row is pushed at stage 0")
                    .tables
                    .last_mut()
                    .expect("the table shell is pushed at stage 3")
                    .null_entries
                    .extend_from_slice(&table.null_entries[self.item..end]);
                if end < table.null_entries.len() {
                    self.item = end;
                    false
                } else {
                    self.item = 0;
                    self.stage = 6;
                    false
                }
            }
            // Unpinned skips, one per step.
            _ => {
                let table = source
                    .tables
                    .get(self.table)
                    .expect("the table shell is pushed at stage 3");
                if let Some(skip) = table.unpinned.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .tables
                        .last_mut()
                        .expect("the table shell is pushed at stage 3")
                        .unpinned
                        .push(Skipped {
                            subject: exact_owned_string(&skip.subject),
                            reason: exact_owned_string(&skip.reason),
                        });
                    self.item += 1;
                    false
                } else {
                    self.table += 1;
                    self.stage = 3;
                    false
                }
            }
        }
    }
}

/// Removed-slot copy cursor (§1.6): exact-capacity clone of one plan
/// [`Slot`](plan::Slot) per stepped pass. Scalars, the object path and
/// both id vectors are copied first (vectors sized exact, module ids
/// extended whole — `Copy` scalars the measure charges as one array);
/// then one name per step. The cursor resets between slots.
pub(super) struct SlotCopy {
    pub(super) item: usize,
    pub(super) stage: u8,
}

impl SlotCopy {
    pub(super) fn new() -> Self {
        Self { item: 0, stage: 0 }
    }

    /// Copies one leaf unit of `source` into `rows`, appending the
    /// destination shell row on the first step. Returns true when the
    /// slot is fully copied, resetting for the next slot.
    pub(super) fn step(&mut self, source: &plan::Slot, rows: &mut Vec<plan::Slot>) -> bool {
        match self.stage {
            // Shell: scalars plus exact vectors, module ids whole.
            0 => {
                let mut module_ids = Vec::with_capacity(source.module_ids.len());
                module_ids.extend_from_slice(&source.module_ids);
                rows.push(plan::Slot {
                    index: source.index,
                    descriptor_index: source.descriptor_index,
                    object: source.object,
                    object_path: exact_owned_string(&source.object_path),
                    file_offset: source.file_offset,
                    names: Vec::with_capacity(source.names.len()),
                    aliased: source.aliased,
                    semantics: source.semantics,
                    semantic_authorized: source.semantic_authorized,
                    semantic_ambiguous: source.semantic_ambiguous,
                    fork_safe: source.fork_safe,
                    module_ids,
                });
                self.item = 0;
                self.stage = 1;
                false
            }
            // Names, one per step.
            _ => {
                if let Some(name) = source.names.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .names
                        .push(exact_owned_string(name));
                    self.item += 1;
                    false
                } else {
                    self.item = 0;
                    self.stage = 0;
                    true
                }
            }
        }
    }
}

/// Generous per-entry B-tree node share for Facts map/set buffers, in
/// bytes on top of the entry's own size. It covers the amortized node
/// header plus allocation padding; actual nodes hold about eleven
/// entries each.
pub(super) const FACTS_TREE_ENTRY_OVERHEAD: usize = 128;

/// Generous byte bound for one lowering refusal reason. Reasons are
/// produced at lowering time, so only their count is measured; every
/// `add_selection_table` refusal in plan.rs is well under this.
pub(super) const FACTS_REFUSAL_REASON_BOUND: usize = 512;

/// One `live_candidate_with_pending` row per step (§1.8). Each row
/// writes only graph buffers, preallocated from a measured bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FactsStep {
    Overlay,
    BindingSkips,
    SelectionLowering,
    ObjectSkips,
    Corroboration,
    Fallbacks,
    Claims,
    Tables,
    Done,
}

/// Byte bound for one skip record with already-measured strings.
pub(super) fn facts_skip_bound(subject_len: usize, reason_len: usize) -> Option<usize> {
    std::mem::size_of::<Skipped>()
        .checked_add(subject_len)?
        .checked_add(reason_len)?
        .checked_add(OWNED_ALLOCATION_PADDING)
}

/// Byte bound for one corroboration entry over `objects` object ids.
pub(super) fn facts_corroboration_entry_bound(objects: usize) -> Option<usize> {
    let set = objects.checked_mul(
        std::mem::size_of::<PinnedObjectId>().checked_add(FACTS_TREE_ENTRY_OVERHEAD * 2)?,
    )?;
    std::mem::size_of::<(BTreeSet<PinnedObjectId>, &'static str)>()
        .checked_add(OWNED_ALLOCATION_PADDING)?
        .checked_add(set)
}

/// Byte bound for one fallback entry with measured proof parts.
pub(super) fn facts_fallback_entry_bound(tables: usize, targets: usize) -> Option<usize> {
    let tables = tables.checked_mul(std::mem::size_of::<BoundTableProof>())?;
    let targets = targets.checked_mul(
        std::mem::size_of::<RequiredTarget>()
            .checked_add(std::mem::size_of::<usize>())?
            .checked_add(FACTS_TREE_ENTRY_OVERHEAD)?,
    )?;
    std::mem::size_of::<ManifestFallback>()
        .checked_add(OWNED_ALLOCATION_PADDING)?
        .checked_add(tables)?
        .checked_add(targets)
}

/// Fixed allowance for one timing key's heap strings. The key's sha
/// field is private to identity.rs; a hex sha is 64 bytes, so 256 is a
/// generous bound, documented here instead of measured.
pub(super) const FACTS_TIMING_KEY_STRINGS: usize = 256;

/// Byte bound for one claim entry with a measured path.
pub(super) fn facts_claim_entry_bound(path_len: usize) -> Option<usize> {
    std::mem::size_of::<SelectionClaimKey>()
        .checked_add(std::mem::size_of::<SelectionClaim>())?
        .checked_add(FACTS_TIMING_KEY_STRINGS)?
        .checked_add(path_len)?
        .checked_add(FACTS_TREE_ENTRY_OVERHEAD)
}

/// Byte bound for one table entry with measured target strings.
pub(super) fn facts_table_entry_bound(targets_bytes: usize) -> Option<usize> {
    std::mem::size_of::<SelectionTableKey>()
        .checked_add(std::mem::size_of::<SelectionTableFact>())?
        .checked_add(FACTS_TIMING_KEY_STRINGS)?
        .checked_add(targets_bytes)?
        .checked_add(FACTS_TREE_ENTRY_OVERHEAD)
}

/// Discovery quanta one live frame collects before it applies them (RB-2).
/// The ring is now staged on every tick, but a frame that applied one
/// 256-item quantum a second fell behind any host producing more lifecycle
/// records than that, and the backlog then overflowed into ring loss.
/// Sixteen quanta, 4,096 items — the staging capacity — per frame; anything
/// left stays queued in ring order for the next frame.
pub(crate) const LIVE_DISCOVERY_FRAME_QUANTA: usize = 16;

pub(crate) const UNFINISHED_DEFERRAL_LOSS: &str =
    "discovery work deferred by a frame budget was never completed before the capture ended";
