//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/graph.rs

use super::*;

impl Engine {
    /// NativePrepare (§1.6): one native prepare credit. Any progress with
    /// a ticket stores it; `Prepared` advances to NativeBegin. Before the
    /// take, an `Err` cancels once and refuses untouched; after the take,
    /// the ticket cancel runs one credit at a time until it returns the
    /// input (untouched) or retains it. The deferral scan runs first: a
    /// `Split` carries the whole input onward (an empty whole closes
    /// without a native call) and `NoPartial` passes through.
    pub(in crate::discovery::engine) fn step_graph_native_prepare(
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
    pub(in crate::discovery::engine) fn step_graph_native_begin(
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
    pub(in crate::discovery::engine) fn step_graph_install(
        &mut self,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        if graph.install_step == 0 {
            if self.graph.graph_inputs_epoch != graph.epoch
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
            graph.retired_backing = self.graph.graph_backing.replace(Box::new(GraphBacking {
                pins: pins_backing,
                modules: modules_backing,
                plan: plan_backing,
                storage: Some(backing_storage),
                facts: std::mem::take(&mut graph.facts.live_storage),
            }));
            std::mem::swap(
                &mut graph.facts.claims,
                &mut self.selection.selection_claims,
            );
            std::mem::swap(
                &mut graph.facts.tables,
                &mut self.selection.selection_tables,
            );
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
}
