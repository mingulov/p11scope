//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/graph.rs

use super::*;

impl Engine {
    /// Plan (§1.6): one strided conservative plan rebuild over the
    /// rebound modules and the loaned pins output. Ready advances to
    /// Facts; any refusal (or a missing loaned input) keeps the
    /// originals and cancels the plan cursor.
    pub(in crate::discovery::engine) fn step_graph_plan(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        let (Some(modules), Some(pins)) = (graph.rebind.modules(), graph.pins.loaned_output())
        else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        let facts = self.publish.capture_facts();
        let mut stable_id = |object: PinnedObjectId| facts.module_id_for_object(pins, object).ok();
        let sources = plan::ConservativePlanSources::new(
            modules,
            self.inputs.manifests(),
            pins,
            self.selection.broad_admit(),
        );
        match self.publish.plan().poll_conservative_rebuild(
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
    pub(in crate::discovery::engine) fn step_graph_facts(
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
}
