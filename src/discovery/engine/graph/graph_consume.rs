//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/graph.rs

use super::*;

impl Engine {
    /// NativePoll (§1.6): one native poll credit. `Pending` stays without
    /// claiming progress; a run that observes no retirement progress for
    /// the whole wedge deadline falls through to the finite incomplete
    /// stop (§1.9). `Closed` splits the input into removed rows plus
    /// storage, records the verdict and installs. A missing ticket refuses
    /// by the mutated flag (defensive).
    pub(in crate::discovery::engine) fn step_graph_native_poll(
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
    pub(in crate::discovery::engine) fn step_graph_consume(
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
                        None => self
                            .selection
                            .selection_bindings
                            .first_key_value()
                            .map(|(id, _)| *id),
                        Some(after) => self
                            .selection
                            .selection_bindings
                            .range((Excluded(after), Unbounded))
                            .next()
                            .map(|(id, _)| *id),
                    };
                    let Some(id) = next else { break };
                    graph.consume.after_binding = Some(id);
                    let selected =
                        self.selection
                            .selection_bindings
                            .get(&id)
                            .is_some_and(|binding| {
                                graph.selection.as_ref().is_some_and(|selection| {
                                    selection.retired().contains(&binding.view)
                                }) && self.retire.retirement_intents.get(&binding.view)
                                    == Some(&RetirementCause::ExpectedRemoval)
                            });
                    if selected
                        && let Some(binding) = self.selection.selection_bindings.get_mut(&id)
                    {
                        binding.coverage.close_naturally();
                    }
                    leaves += 1;
                }
                let done = match graph.consume.after_binding {
                    None => true,
                    Some(after) => self
                        .selection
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
                    self.retire.pending_rejected_keys.remove(&key);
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
    pub(in crate::discovery::engine) fn step_graph_consume_view(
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
        let Some(cause) = self.retire.retirement_intents.get(&view).copied() else {
            // No intent (pending before Q): only the pending entry drops.
            self.retire.pending_retirements.remove(&view);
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
            self.retire
                .retirement_intents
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
        self.retire.retirement_intents.remove(&view);
        self.retire.ready_expected_removals.remove(&view);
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
        self.retire.pending_retirements.remove(&view);
        graph.consume.after_view = Some(view);
        service
    }
}
