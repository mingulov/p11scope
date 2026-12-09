//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity/conservative_copy/scanned_rebind.rs

use super::*;

impl ScannedRebindCursor {
    /// Reclamation, not graph/semantic completion. With no borrowed pin
    /// owner, unknown shared or Weak export backing remains paid/refused.
    pub(crate) fn reclaim(
        &mut self,
        mut pins: Option<&mut PinnedConservativeCursor>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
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
        if self.phase == BindPhase::Reclaimed {
            self.release_loan(pins)?;
            return Ok(GraphStep::Ready);
        }
        self.phase = BindPhase::Reclaim;
        for _ in 0..work {
            if let Some(owner) = pins.as_deref_mut()
                && let Some((_, original)) = owner.rebind_old_pins.as_mut()
            {
                if original.next().is_none() {
                    drop(owner.rebind_old_pins.take());
                }
                // Abort disposes at most one original scalar claim;
                // both old/new buffers remain with their paid H1 owner.
                continue;
            }
            let actual = pins.as_deref().and_then(|owner| owner.output.as_ref());
            self.reclaim_one(actual, None, false)?;
            if self.phase == BindPhase::Reclaimed {
                self.release_loan(pins)?;
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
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
            BindPhase::Installed | BindPhase::Reclaim | BindPhase::Reclaimed => {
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

    /// Reclaims the old canonical modules against the live installed
    /// pins: aliased exports are released, Session-shared exports drop
    /// our clone, exclusive slices drain element-wise, and the pins
    /// loan is released last.
    pub(crate) fn reclaim_installed(
        &mut self,
        pins: &mut PinnedConservativeCursor,
        live_pins: &PinnedObjects,
        handoff: &mut RetiredFileHandoff,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        // Module exports drain exclusively and modules hold no files,
        // so installed rebind reclaim takes but never fills the
        // handoff; the shared reservation stays untouched. These
        // parameters keep the graph's per-credit reclaim loop uniform.
        let _ = (handoff, reserve);
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        if self.phase == BindPhase::Reclaimed {
            return Ok(GraphStep::Ready);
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
        for _ in 0..work {
            let old = pins.output.as_ref();
            self.reclaim_one(Some(live_pins), old, true)?;
            if self.phase == BindPhase::Reclaimed {
                pins.rebind_owner = None;
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }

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

    pub(in crate::discovery::identity::conservative_copy) fn reclaim_one(
        &mut self,
        pins: Option<&PinnedObjects>,
        old: Option<&PinnedObjects>,
        installed: bool,
    ) -> Result<(), GraphRefusal> {
        if let Some(skip) = &mut self.old_skip_leaf {
            if reclaim_skip(skip) {
                self.old_skip_leaf = None;
            }
            return Ok(());
        }
        if let Some(original) = &mut self.old_skips {
            if let Some(skip) = original.next() {
                self.old_skip_leaf = Some(skip);
            } else {
                drop(self.old_skips.take());
            }
            return Ok(());
        }
        if let Some(module) = &mut self.reconciled_drain {
            if module.advance(pins, old, installed)? {
                self.reconciled_drain = None;
            }
            return Ok(());
        }
        if let Some(module) = &mut self.module_drain {
            if module.advance() {
                self.module_drain = None;
            }
            return Ok(());
        }
        match self.reclaim_stage {
            0 => {
                if let Some(normalize) = &mut self.normalize {
                    if normalize.reclaim_one() {
                        self.normalize = None;
                    }
                } else {
                    self.reclaim_stage = 1;
                }
            }
            1 => {
                drop(self.normalized.take());
                self.reclaim_stage = 2;
            }
            2 => {
                if let Some(copy) = &mut self.skip_copy {
                    if reclaim_skip(&mut copy.skip) {
                        self.skip_copy = None;
                    }
                } else {
                    self.reclaim_stage = 3;
                }
            }
            3 => {
                if let Some(skip) = &mut self.skip_primary {
                    if reclaim_skip(skip) {
                        self.skip_primary = None;
                    }
                } else {
                    self.reclaim_stage = 4;
                }
            }
            4 => {
                drop(self.entry.take());
                self.reclaim_stage = 5;
            }
            5 => {
                if let Some(entries) = &mut self.entries {
                    if let Some(entry) = entries.next() {
                        drop(entry.object_path);
                    } else {
                        drop(self.entries.take());
                    }
                } else {
                    self.reclaim_stage = 6;
                }
            }
            6 => {
                drop(std::mem::take(&mut self.ids));
                self.reclaim_stage = 7;
            }
            // One live block per step: the per-entry forward
            // proof reclaims in its own stages beside the
            // identity rows it parallels.
            7 => {
                drop(std::mem::take(&mut self.verified));
                self.reclaim_stage = 8;
            }
            8 => {
                if self.entry_objects.pop().is_none() {
                    drop(std::mem::take(&mut self.entry_objects));
                    self.reclaim_stage = 9;
                }
            }
            9 => {
                if self.forward_verified.pop().is_none() {
                    drop(std::mem::take(&mut self.forward_verified));
                    self.reclaim_stage = 10;
                }
            }
            10 => {
                if let Some(module) = self.module.take() {
                    self.module_drain = Some(ModuleDrain::new(module));
                } else {
                    self.reclaim_stage = 11;
                }
            }
            11 => {
                if let Some(originals) = &mut self.originals {
                    if let Some(module) = originals.next() {
                        self.module_drain = Some(ModuleDrain::new(module));
                    } else {
                        drop(self.originals.take());
                    }
                } else {
                    self.reclaim_stage = 12;
                }
            }
            12 => {
                if let Some(module) = self.modules.pop() {
                    self.reconciled_drain = Some(ReconciledDrain::new(module));
                } else {
                    drop(std::mem::take(&mut self.modules));
                    self.reclaim_stage = 13;
                }
            }
            13 => {
                if let Some(skip) = &mut self.skip_primary {
                    if reclaim_skip(skip) {
                        self.skip_primary = None;
                    }
                } else if let Some(skip) = self.skipped.pop() {
                    self.skip_primary = Some(skip);
                } else {
                    drop(std::mem::take(&mut self.skipped));
                    self.reclaim_stage = 14;
                }
            }
            14 => {
                if self.growth.pop_first().is_none() {
                    drop(std::mem::take(&mut self.growth));
                    self.reclaim_stage = 15;
                }
            }
            // Refunds follow actual nested/suffix/empty-root teardown.
            15 => {
                self.input_storage = None;
                self.reclaim_stage = 16;
            }
            16 => {
                self.output_storage = None;
                self.reclaim_stage = 17;
            }
            17 => {
                self.header_storage = None;
                self.reclaim_stage = 18;
            }
            _ => {
                self.phase = BindPhase::Reclaimed;
            }
        }
        Ok(())
    }
}
