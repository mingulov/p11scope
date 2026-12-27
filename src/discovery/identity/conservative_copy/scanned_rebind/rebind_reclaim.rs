//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity/conservative_copy/scanned_rebind.rs

use super::*;

impl ScannedRebindCursor {
    /// Reclamation, not graph/semantic completion. Also gives the pins
    /// cursor its loaned output back.
    #[cfg(test)]
    pub(crate) fn reclaim(
        &mut self,
        mut pins: Option<&mut PinnedConservativeCursor>,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        self.check_pool(reserve)?;
        if self.taken && !self.completed && pins.is_none() {
            return Err(GraphRefusal::Identity);
        }
        if let Some(owner) = pins.as_deref()
            && self.fence.is_some()
        {
            if self.phase == BindPhase::Reclaimed {
                let fence = self.fence.ok_or(GraphRefusal::Identity)?;
                if owner.output.as_ref().and_then(|output| output.copy_source)
                    != Some(fence.candidate)
                    || owner.rebind_owner.is_some_and(|held| held != fence.input)
                {
                    return Err(GraphRefusal::Identity);
                }
            } else {
                self.check_candidate(owner)?;
            }
        }
        if self.phase != BindPhase::Reclaimed {
            if let Some(owner) = pins.as_deref_mut() {
                // An aborted bind still holds claim ids; plain memory.
                owner.rebind_old_pins = None;
            }
            self.drop_everything();
        }
        self.release_loan(pins)
    }

    /// O(1) install sink: swaps the bound modules into the canonical;
    /// the cursor now holds the old canonical modules for
    /// `reclaim_installed`. The module payment moves into the backing.
    pub(crate) fn install_ready(
        &mut self,
        canonical: &mut Vec<ReconciledModule>,
    ) -> Result<InstalledModulesBacking, GraphRefusal> {
        if self.cancelled {
            return Err(GraphRefusal::Cancelled);
        }
        match self.phase {
            BindPhase::Ready => {}
            BindPhase::Installed | BindPhase::Reclaimed => {
                return Err(GraphRefusal::Cancelled);
            }
            _ => return Err(GraphRefusal::Identity),
        }
        std::mem::swap(&mut self.modules, canonical);
        self.phase = BindPhase::Installed;
        Ok(InstalledModulesBacking {
            input_storage: self.input_storage.take(),
            output_storage: self.output_storage.take(),
            header_storage: self.header_storage.take(),
        })
    }

    /// Drops the old canonical modules, held here since `install_ready`,
    /// and releases the pins loan.
    pub(crate) fn reclaim_installed(
        &mut self,
        pins: &mut PinnedConservativeCursor,
        live_pins: &PinnedObjects,
    ) -> Result<(), GraphRefusal> {
        if self.phase == BindPhase::Reclaimed {
            return Ok(());
        }
        if self.phase != BindPhase::Installed {
            return Err(GraphRefusal::Identity);
        }
        let fence = self.fence.ok_or(GraphRefusal::Identity)?;
        if live_pins.copy_source != Some(fence.candidate)
            || pins.installed != Some(fence.candidate)
            || pins.rebind_owner.is_some_and(|held| held != fence.input)
            || pins.rebind_old_pins.is_some()
        {
            return Err(GraphRefusal::Identity);
        }
        self.drop_everything();
        pins.rebind_owner = None;
        Ok(())
    }

    /// Modules hold no files, so everything goes at once. The leases pay
    /// for those buffers and are returned after they are gone.
    fn drop_everything(&mut self) {
        let leases = (
            self.input_storage.take(),
            self.output_storage.take(),
            self.header_storage.take(),
        );
        *self = Self {
            phase: BindPhase::Reclaimed,
            fence: self.fence,
            cancelled: self.cancelled,
            taken: self.taken,
            completed: self.completed,
            input_required: self.input_required,
            extra_required: self.extra_required,
            claim_required: self.claim_required,
            ..Self::new()
        };
        drop(leases);
    }

    #[cfg(test)]
    pub(in crate::discovery::identity::conservative_copy) fn release_loan(
        &self,
        pins: Option<&mut PinnedConservativeCursor>,
    ) -> Result<(), GraphRefusal> {
        if self.taken
            && let Some(pins) = pins
        {
            let fence = self.fence.ok_or(GraphRefusal::Identity)?;
            if pins.rebind_old_pins.is_some() {
                return Err(GraphRefusal::Identity);
            }
            if let Some(owner) = pins.rebind_owner {
                if owner != fence.input {
                    return Err(GraphRefusal::Identity);
                }
                pins.rebind_owner = None;
                pins.rebind_complete = false;
                pins.phase = if self.completed && !self.cancelled {
                    Phase::Ready
                } else {
                    Phase::RebindAborted
                };
            }
        }
        Ok(())
    }
}
