//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity/conservative_copy/scanned_rebind.rs

use super::*;

/// Payment for installed canonical modules: moved out of the rebind
/// cursor by the install sink, held while the canonical owns them.
#[derive(Debug)]
pub(crate) struct InstalledModulesBacking {
    pub(in crate::discovery::identity::conservative_copy) input_storage: Option<ResourceLease>,
    pub(in crate::discovery::identity::conservative_copy) output_storage: Option<ResourceLease>,
    pub(in crate::discovery::identity::conservative_copy) header_storage: Option<ResourceLease>,
}

/// Owns the original iterator/suffix and every output/temporary request.
/// No read-only view exists until all original binding and claims finish.
pub(crate) struct ScannedRebindCursor {
    pub(in crate::discovery::identity::conservative_copy) phase: BindPhase,
    pub(in crate::discovery::identity::conservative_copy) fence: Option<BindFence>,
    pub(in crate::discovery::identity::conservative_copy) cancelled: bool,
    pub(in crate::discovery::identity::conservative_copy) taken: bool,
    pub(in crate::discovery::identity::conservative_copy) completed: bool,
    pub(in crate::discovery::identity::conservative_copy) input_required: Option<usize>,
    pub(in crate::discovery::identity::conservative_copy) extra_required: Option<usize>,
    pub(in crate::discovery::identity::conservative_copy) claim_required: Option<usize>,
    pub(in crate::discovery::identity::conservative_copy) header_bytes: usize,
    pub(in crate::discovery::identity::conservative_copy) input_bytes: usize,
    pub(in crate::discovery::identity::conservative_copy) extra_bytes: usize,
    pub(in crate::discovery::identity::conservative_copy) claim_bytes: usize,
    pub(in crate::discovery::identity::conservative_copy) max_skips: usize,
    pub(in crate::discovery::identity::conservative_copy) growth: BTreeMap<ProcessViewId, Growth>,
    pub(in crate::discovery::identity::conservative_copy) input_measure: ScannedInputMeasure,
    pub(in crate::discovery::identity::conservative_copy) module_pos: usize,
    pub(in crate::discovery::identity::conservative_copy) table_pos: usize,
    pub(in crate::discovery::identity::conservative_copy) item_pos: usize,
    pub(in crate::discovery::identity::conservative_copy) last_view: Option<ProcessViewId>,
    pub(in crate::discovery::identity::conservative_copy) last_pin: Option<PinnedObjectId>,
    pub(in crate::discovery::identity::conservative_copy) bucket: u8,
    pub(in crate::discovery::identity::conservative_copy) originals:
        Option<std::vec::IntoIter<ScannedModule>>,
    pub(in crate::discovery::identity::conservative_copy) module: Option<ScannedModule>,
    pub(in crate::discovery::identity::conservative_copy) object: Option<PinnedObjectId>,
    pub(in crate::discovery::identity::conservative_copy) entries:
        Option<std::vec::IntoIter<ScannedEntry>>,
    pub(in crate::discovery::identity::conservative_copy) old_skips:
        Option<std::vec::IntoIter<Skipped>>,
    pub(in crate::discovery::identity::conservative_copy) old_skip_leaf: Option<Skipped>,
    pub(in crate::discovery::identity::conservative_copy) entry: Option<ScannedEntry>,
    pub(in crate::discovery::identity::conservative_copy) ids: Vec<PinnedObjectId>,
    pub(in crate::discovery::identity::conservative_copy) verified: Vec<bool>,
    pub(in crate::discovery::identity::conservative_copy) entry_objects: Vec<Vec<PinnedObjectId>>,
    pub(in crate::discovery::identity::conservative_copy) forward_verified: Vec<Vec<bool>>,
    pub(in crate::discovery::identity::conservative_copy) normalize: Option<Normalize>,
    pub(in crate::discovery::identity::conservative_copy) normalized: Option<String>,
    pub(in crate::discovery::identity::conservative_copy) skip_copy: Option<SkipCopy>,
    pub(in crate::discovery::identity::conservative_copy) skip_primary: Option<Skipped>,
    pub(in crate::discovery::identity::conservative_copy) skip_reason: &'static str,
    pub(in crate::discovery::identity::conservative_copy) modules: Vec<ReconciledModule>,
    pub(in crate::discovery::identity::conservative_copy) skipped: Vec<Skipped>,
    pub(in crate::discovery::identity::conservative_copy) module_drain: Option<ModuleDrain>,
    pub(in crate::discovery::identity::conservative_copy) reconciled_drain: Option<ReconciledDrain>,
    pub(in crate::discovery::identity::conservative_copy) reclaim_stage: u8,
    // Original nested buffers can move into output rows; this payment
    // stays until ALL those owners, not merely the input Vec, die.
    pub(in crate::discovery::identity::conservative_copy) input_storage: Option<ResourceLease>,
    pub(in crate::discovery::identity::conservative_copy) output_storage: Option<ResourceLease>,
    pub(in crate::discovery::identity::conservative_copy) header_storage: Option<ResourceLease>,
}

impl ScannedRebindCursor {
    pub(crate) fn new() -> Self {
        Self {
            phase: BindPhase::New,
            fence: None,
            cancelled: false,
            taken: false,
            completed: false,
            input_required: None,
            extra_required: None,
            claim_required: None,
            header_bytes: 0,
            input_bytes: 0,
            extra_bytes: 0,
            claim_bytes: 0,
            max_skips: 0,
            growth: BTreeMap::new(),
            input_measure: ScannedInputMeasure::empty(),
            module_pos: 0,
            table_pos: 0,
            item_pos: 0,
            last_view: None,
            last_pin: None,
            bucket: 0,
            originals: None,
            module: None,
            object: None,
            entries: None,
            old_skips: None,
            old_skip_leaf: None,
            entry: None,
            ids: Vec::new(),
            verified: Vec::new(),
            entry_objects: Vec::new(),
            forward_verified: Vec::new(),
            normalize: None,
            normalized: None,
            skip_copy: None,
            skip_primary: None,
            skip_reason: "",
            modules: Vec::new(),
            skipped: Vec::new(),
            module_drain: None,
            reconciled_drain: None,
            reclaim_stage: 0,
            input_storage: None,
            output_storage: None,
            header_storage: None,
        }
    }
    pub(crate) fn modules(&self) -> Option<&[ReconciledModule]> {
        (self.phase == BindPhase::Ready).then_some(self.modules.as_slice())
    }
    pub(crate) fn skipped(&self) -> Option<&[Skipped]> {
        (self.phase == BindPhase::Ready).then_some(self.skipped.as_slice())
    }
    pub(crate) fn required_bytes(&self) -> Option<usize> {
        self.extra_required
    }
    pub(crate) fn required_input_bytes(&self) -> Option<usize> {
        self.input_required
    }
    pub(crate) fn required_claim_bytes(&self) -> Option<usize> {
        self.claim_required
    }
    pub(crate) fn cancel(&mut self) {
        self.cancelled = true;
    }

    pub(in crate::discovery::identity::conservative_copy) fn check_pool(
        &self,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        for lease in [
            &self.header_storage,
            &self.input_storage,
            &self.output_storage,
        ] {
            if lease
                .as_ref()
                .is_some_and(|lease| !reserve.covers(lease, 0))
            {
                return Err(GraphRefusal::Identity);
            }
        }
        Ok(())
    }

    pub(in crate::discovery::identity::conservative_copy) fn check_candidate(
        &self,
        pins: &PinnedConservativeCursor,
    ) -> Result<(), GraphRefusal> {
        let fence = self.fence.ok_or(GraphRefusal::Identity)?;
        let output = pins.output.as_ref().ok_or(GraphRefusal::Identity)?;
        if output.copy_source != Some(fence.candidate) {
            return Err(GraphRefusal::Identity);
        }
        if output.revision != fence.revision
            || output.copy_version != fence.version
            || output.changed.get() != fence.changed
        {
            return Err(GraphRefusal::SourceChanged);
        }
        if self.taken {
            if pins.rebind_owner != Some(fence.input) {
                return Err(GraphRefusal::Identity);
            }
        } else if pins.phase != Phase::Ready || pins.rebind_owner.is_some() {
            return Err(GraphRefusal::Identity);
        }
        Ok(())
    }

    pub(in crate::discovery::identity::conservative_copy) fn begin_measure(
        &mut self,
        pins: &PinnedConservativeCursor,
        input: &RetainedScannedInputs,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        if pins.phase != Phase::Ready
            || pins.rebind_owner.is_some()
            || pins.claim_backing.is_some()
            || !reserve.covers(&input.storage, 0)
            || pins
                .header
                .as_ref()
                .is_none_or(|lease| !reserve.covers(lease, 0))
        {
            return Err(GraphRefusal::Identity);
        }
        let output = pins.output.as_ref().ok_or(GraphRefusal::Identity)?;
        if output.revision == u64::MAX
            || output
                .copy_version
                .checked_add(2)
                .is_none_or(|version| version == u64::MAX)
        {
            return Err(GraphRefusal::SourceChanged);
        }
        let header_bytes = std::mem::size_of::<Self>()
            .checked_add(OWNED_ALLOCATION_PADDING)
            .and_then(|bytes| {
                bytes.checked_add(tree::<ProcessViewId, Growth>(input.rows.len()).ok()?)
            })
            .ok_or(GraphRefusal::Overflow)?;
        let storage = reserve
            .reserve(header_bytes)
            .map_err(GraphRefusal::Storage)?;
        self.fence = Some(BindFence {
            candidate: output.copy_source.ok_or(GraphRefusal::Identity)?,
            input: input.identity,
            revision: output.revision,
            version: output.copy_version,
            changed: output.changed.get(),
        });
        self.header_storage = Some(storage);
        self.header_bytes = header_bytes;
        self.input_measure = ScannedInputMeasure::new(input.rows.capacity())?;
        self.extra_bytes = header_bytes
            .checked_add(bytes_for::<ReconciledModule>(input.rows.len())?)
            .ok_or(GraphRefusal::Overflow)?;
        self.claim_bytes = tree::<ProcessViewId, ViewClaims>(input.rows.len())?;
        self.phase = BindPhase::MeasureInput;
        Ok(())
    }

    pub(in crate::discovery::identity::conservative_copy) fn measure(
        &mut self,
        pins: &PinnedObjects,
        input: &RetainedScannedInputs,
    ) -> Result<(), GraphRefusal> {
        match self.phase {
            BindPhase::MeasureInput => {
                if let Some(module) = input.rows.get(self.module_pos) {
                    if self.input_measure.step(module)? {
                        self.module_pos += 1;
                    }
                } else {
                    self.input_bytes = self.input_measure.bytes();
                    add(&mut self.extra_bytes, self.input_measure.extra())?;
                    self.max_skips = self.input_measure.max_skips();
                    self.growth = self.input_measure.take_growth();
                    add(&mut self.extra_bytes, bytes_for::<Skipped>(self.max_skips)?)?;
                    self.last_view = None;
                    self.phase = BindPhase::MeasureViews;
                }
            }
            BindPhase::MeasureViews => {
                if let Some((view, growth)) = next_map(&self.growth, self.last_view.as_ref()) {
                    self.last_view = Some(*view);
                    let old = pins.ownership.get(view);
                    let tables = old
                        .map_or(0, |old| old.tables.capacity())
                        .max(growth.tables);
                    let targets = old
                        .map_or(0, |old| old.targets.capacity())
                        .max(growth.targets);
                    let pin_count = old
                        .map_or(0, |old| old.pins.len())
                        .checked_add(growth.pins)
                        .ok_or(GraphRefusal::Overflow)?;
                    let pin_count = old.map_or(0, |old| old.pins.capacity()).max(pin_count);
                    add(&mut self.claim_bytes, bytes_for::<PinnedObjectId>(tables)?)?;
                    add(
                        &mut self.claim_bytes,
                        bytes_for::<(PinnedObjectId, u64)>(targets)?,
                    )?;
                    add(
                        &mut self.claim_bytes,
                        bytes_for::<PinnedObjectId>(pin_count)?,
                    )?;
                } else {
                    self.last_pin = None;
                    self.phase = BindPhase::MeasurePin;
                }
            }
            BindPhase::MeasurePin => {
                if let Some((id, entry)) = next_map(&pins.by_id, self.last_pin.as_ref()) {
                    self.last_pin = Some(*id);
                    add(
                        &mut self.extra_bytes,
                        bytes_for::<(String, u64)>(entry.exports.len())?,
                    )?;
                    add(&mut self.extra_bytes, 2 * std::mem::size_of::<usize>())?;
                    self.item_pos = 0;
                    self.phase = BindPhase::MeasurePinExports;
                } else {
                    self.input_required = Some(self.input_bytes);
                    self.claim_required = Some(self.claim_bytes);
                    self.extra_required = Some(
                        self.extra_bytes
                            .checked_add(self.claim_bytes)
                            .ok_or(GraphRefusal::Overflow)?,
                    );
                    self.phase = BindPhase::Admit;
                }
            }
            BindPhase::MeasurePinExports => {
                let entry = pins
                    .by_id
                    .get(&self.last_pin.ok_or(GraphRefusal::Identity)?)
                    .ok_or(GraphRefusal::Identity)?;
                if let Some((text, _)) = entry.exports.get(self.item_pos) {
                    add(&mut self.extra_bytes, charge_text(text)?)?;
                    self.item_pos += 1;
                } else {
                    self.phase = BindPhase::MeasurePin;
                }
            }
            _ => return Err(GraphRefusal::Identity),
        }
        Ok(())
    }
}
