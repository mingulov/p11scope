//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

#[allow(dead_code)]
impl AttachPlan {
    /// Removal-only rebuild of this plan from surviving sources, one bounded
    /// step per credit. See the [`ConservativePlanCursor`] docs for the
    /// derivation rules.
    pub(crate) fn poll_conservative_rebuild(
        &self,
        source: ConservativePlanSources<'_>,
        stable_id: &mut dyn FnMut(PinnedObjectId) -> Option<ModuleId>,
        cursor: &mut ConservativePlanCursor,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        match cursor.fence {
            Some(fence) => fence.check(self)?,
            None => cursor.fence = Some(PlanFence::snapshot(self)?),
        }
        if cursor.phase == ConservativePlanPhase::Cancelled {
            return Err(GraphRefusal::Cancelled);
        }
        if cursor.phase == ConservativePlanPhase::Refused {
            return Err(cursor.refusal.expect("a refused cursor keeps its refusal"));
        }
        if cursor.phase == ConservativePlanPhase::Ready
            || cursor.phase == ConservativePlanPhase::Installed
        {
            return Ok(GraphStep::Ready);
        }
        if cursor.phase == ConservativePlanPhase::Reclaim
            || cursor.phase == ConservativePlanPhase::Reclaimed
        {
            return Err(GraphRefusal::Cancelled);
        }
        for _ in 0..work {
            if cursor.advance(self, &source, stable_id, reserve)? {
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }

    /// An empty plan shell under the given policy/scope for the conservative
    /// cursor to fill in strided. O(1): no slots, no tables.
    pub(super) fn empty_like(
        admission_policy: AdmissionPolicy,
        admission_scope: AdmissionScope,
    ) -> Self {
        let mut out = Self::from_indexed_slots(Vec::new(), admission_policy)
            .expect("an empty slot vec is always a valid plan");
        out.admission_scope = admission_scope;
        out
    }

    #[cfg(test)]
    pub(crate) fn poison_token_for_test(&mut self) {
        self.token = PlanToken(PLAN_TOKEN_POISON);
    }
}
