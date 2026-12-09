//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
        if matches!(cursor.phase, BindPhase::Reclaim | BindPhase::Reclaimed) {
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

pub(in crate::discovery::identity::conservative_copy) struct ReconciledDrain {
    pub(in crate::discovery::identity::conservative_copy) object: PinnedObjectId,
    pub(in crate::discovery::identity::conservative_copy) module: Option<ModuleDrain>,
    pub(in crate::discovery::identity::conservative_copy) ids: Vec<Vec<PinnedObjectId>>,
    pub(in crate::discovery::identity::conservative_copy) verified: Vec<Vec<bool>>,
    pub(in crate::discovery::identity::conservative_copy) exports: Option<Arc<[(String, u64)]>>,
    pub(in crate::discovery::identity::conservative_copy) drained: usize,
}
impl ReconciledDrain {
    pub(in crate::discovery::identity::conservative_copy) fn new(module: ReconciledModule) -> Self {
        Self {
            object: module.object,
            module: Some(ModuleDrain::new(module.scanned)),
            ids: module.entry_objects,
            verified: module.forward_verified,
            exports: Some(module.exports),
            drained: 0,
        }
    }
    pub(in crate::discovery::identity::conservative_copy) fn advance(
        &mut self,
        pins: Option<&PinnedObjects>,
        old: Option<&PinnedObjects>,
        installed: bool,
    ) -> Result<bool, GraphRefusal> {
        if let Some(module) = &mut self.module {
            if module.advance() {
                self.module = None;
            }
            return Ok(false);
        }
        if self.ids.pop().is_some() {
            return Ok(false);
        }
        if self.verified.pop().is_some() {
            return Ok(false);
        }
        if self.ids.capacity() != 0 {
            drop(std::mem::take(&mut self.ids));
            return Ok(false);
        }
        if self.verified.capacity() != 0 {
            drop(std::mem::take(&mut self.verified));
            return Ok(false);
        }
        if let Some(exports) = self.exports.as_mut() {
            let live_alias = pins
                .and_then(|pins| pins.by_id.get(&self.object))
                .is_some_and(|entry| Arc::ptr_eq(&entry.exports, exports));
            let old_alias = old
                .and_then(|pins| pins.by_id.get(&self.object))
                .is_some_and(|entry| Arc::ptr_eq(&entry.exports, exports));
            if live_alias || old_alias {
                drop(self.exports.take());
                return Ok(false);
            }
            if installed && Arc::strong_count(exports) > 1 {
                // Installed mode only: a Session-held clone proves our
                // drop cannot be the last one. Release our share as
                // one leaf instead of forgetting the graph.
                drop(self.exports.take());
                return Ok(false);
            }
            let slice = Arc::get_mut(exports).ok_or(GraphRefusal::Identity)?;
            if self.drained < slice.len() {
                drop(std::mem::take(&mut slice[self.drained].0));
                self.drained += 1;
                return Ok(false);
            }
            // The same approved final-layout transition as H1. No
            // mutable/public Arc exposure exists in reclamation.
            let slice = Arc::get_mut(exports).ok_or(GraphRefusal::Identity)?;
            if slice.len() != self.drained {
                return Err(GraphRefusal::Identity);
            }
            let exports = self.exports.take().ok_or(GraphRefusal::Identity)?;
            // SAFETY: each owned String was taken/freed individually;
            // get_mut just re-proved exclusivity/noWeak, drained==len,
            // and the original allocation/metadata is transferred once.
            unsafe {
                deallocate_drained_unique_arc(exports);
            }
            return Ok(false);
        }
        Ok(true)
    }
}
