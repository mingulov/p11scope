//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity/conservative_copy/scanned_rebind.rs

use super::*;

impl PinnedConservativeCursor {
    /// Terminal rebind with claim authority (merge-ownership spec §7
    /// E13): rows whose view the authority denies still reconcile —
    /// their exact attached targets ride into the terminal plan —
    /// but file no claims, exactly like the live gated binder.
    pub(crate) fn poll_scanned_rebind(
        &mut self,
        input: &mut Option<RetainedScannedInputs>,
        cursor: &mut ScannedRebindCursor,
        reserve: &SemanticResourceReserver,
        work: usize,
        authority: &ClaimAuthority,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        if cursor.cancelled {
            return Err(GraphRefusal::Cancelled);
        }
        cursor.check_pool(reserve)?;
        let mut credits = work;
        if cursor.phase == BindPhase::New {
            cursor.begin_measure(self, input.as_ref().ok_or(GraphRefusal::Identity)?, reserve)?;
            // Construction/binding of the first measurement itself
            // consumes one credit and takes no original allocation.
            credits -= 1;
        }
        cursor.check_candidate(self)?;
        if cursor.taken {
            if input.is_some() {
                return Err(GraphRefusal::Identity);
            }
        } else {
            let original = input.as_ref().ok_or(GraphRefusal::Identity)?;
            if Some(original.identity) != cursor.fence.map(|fence| fence.input)
                || !reserve.covers(&original.storage, 0)
            {
                return Err(GraphRefusal::Identity);
            }
        }
        if cursor.phase == BindPhase::Reclaimed {
            return Err(GraphRefusal::Cancelled);
        }
        for _ in 0..credits {
            match cursor.phase {
                BindPhase::MeasureInput
                | BindPhase::MeasureViews
                | BindPhase::MeasurePin
                | BindPhase::MeasurePinExports => {
                    let original = input.as_ref().ok_or(GraphRefusal::Identity)?;
                    cursor.measure(
                        self.output.as_ref().ok_or(GraphRefusal::Identity)?,
                        original,
                    )?;
                }
                BindPhase::Admit => cursor.admit(self, input, reserve)?,
                BindPhase::Ready => return Ok(GraphStep::Ready),
                _ => {
                    cursor.bind_one(
                        self.output.as_mut().ok_or(GraphRefusal::Identity)?,
                        &mut self.rebind_old_pins,
                        authority,
                    )?;
                    if cursor.phase == BindPhase::Ready {
                        self.rebind_complete = true;
                        return Ok(GraphStep::Ready);
                    }
                }
            }
        }
        Ok(GraphStep::Advanced)
    }

    #[cfg(test)]
    pub(crate) fn reference_rebind_claims_for_test(
        &self,
        view: ProcessViewId,
    ) -> Option<&ViewClaims> {
        self.output.as_ref()?.ownership.get(&view)
    }
}
