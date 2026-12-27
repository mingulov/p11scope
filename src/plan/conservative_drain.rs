//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/plan.rs

use super::*;

impl ConservativePlanCursor {
    // consumed by T4: installs the Ready output into the canonical plan.
    pub(crate) fn swap_ready(
        &mut self,
        canonical: &mut AttachPlan,
    ) -> Result<InstalledPlanBacking, GraphRefusal> {
        if self.phase == ConservativePlanPhase::Cancelled {
            return Err(GraphRefusal::Cancelled);
        }
        if self.phase != ConservativePlanPhase::Ready {
            return Err(GraphRefusal::Identity);
        }
        let mut output = self.output.take().ok_or(GraphRefusal::Identity)?;
        std::mem::swap(&mut output, canonical);
        self.old = Some(output);
        self.phase = ConservativePlanPhase::Installed;
        Ok(InstalledPlanBacking {
            output: self.storage.take(),
            header: None,
        })
    }

    // consumed by T4: drops the derivation after install or refusal.
    pub(crate) fn reclaim(&mut self) {
        // The cursor owns plain memory only, so it goes at once. The lease
        // pays for those buffers and is returned after they are gone.
        let lease = self.storage.take();
        *self = Self {
            phase: ConservativePlanPhase::Reclaimed,
            ..Self::new()
        };
        drop(lease);
    }

    // consumed by T4: abandons the derivation; drops nothing.
    pub(crate) fn cancel(&mut self) {
        self.phase = ConservativePlanPhase::Cancelled;
    }
}
