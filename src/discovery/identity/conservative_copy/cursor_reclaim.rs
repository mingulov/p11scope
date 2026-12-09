//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity/conservative_copy.rs

use super::*;

impl PinnedConservativeCursor {
    pub(super) fn advance(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        match self.phase {
            Phase::New => {
                let fence = SourceFence::new(source, selection)?;
                let measured = Self::initial_bound(source, selection)?;
                let header = reserve
                    .reserve(std::mem::size_of::<Self>() + OWNED_ALLOCATION_PADDING)
                    .map_err(GraphRefusal::Storage)?;
                self.fence = Some(fence);
                self.header = Some(header);
                self.measured = measured;
                self.phase = Phase::MeasureEntries;
            }
            Phase::MeasureEntries => {
                if let Some((id, entry)) = next_map(&source.by_id, self.last_id.as_ref()) {
                    self.last_id = Some(*id);
                    for text in [&entry.raw.path, &entry.path, &entry.sha256] {
                        add(
                            &mut self.measured,
                            text.capacity()
                                .checked_add(OWNED_ALLOCATION_PADDING)
                                .ok_or(GraphRefusal::Overflow)?,
                        )?;
                    }
                    if let Some(text) = &entry.build_id {
                        add(
                            &mut self.measured,
                            text.capacity()
                                .checked_add(OWNED_ALLOCATION_PADDING)
                                .ok_or(GraphRefusal::Overflow)?,
                        )?;
                    }
                    // Shared backing can become uniquely owned during
                    // reclamation; keep its complete nested envelope paid.
                    add(
                        &mut self.measured,
                        bytes_for::<(String, u64)>(entry.exports.len())?,
                    )?;
                    add(
                        &mut self.measured,
                        bytes_for::<u64>(entry.function_starts.len())?,
                    )?;
                    self.index = 0;
                    self.phase = Phase::MeasureExports;
                } else {
                    self.next_phase(Phase::MeasureClaims);
                }
            }
            Phase::MeasureExports => {
                let old = source
                    .by_id
                    .get(&self.last_id.ok_or(GraphRefusal::Identity)?)
                    .ok_or(GraphRefusal::SourceChanged)?;
                if let Some((text, _)) = old.exports.get(self.index) {
                    add(
                        &mut self.measured,
                        text.capacity()
                            .checked_add(OWNED_ALLOCATION_PADDING)
                            .ok_or(GraphRefusal::Overflow)?,
                    )?;
                    self.index += 1;
                } else {
                    self.phase = Phase::MeasureEntries;
                }
            }
            Phase::MeasureClaims => {
                if let Some((view, claims)) = next_map(&source.ownership, self.last_view.as_ref()) {
                    self.last_view = Some(*view);
                    let count = claims
                        .tables
                        .len()
                        .checked_add(claims.targets.len())
                        .and_then(|sum| sum.checked_add(claims.pins.len()))
                        .ok_or(GraphRefusal::Overflow)?;
                    add(
                        &mut self.measured,
                        bytes_for::<PinnedObjectId>(claims.tables.capacity())?,
                    )?;
                    add(
                        &mut self.measured,
                        bytes_for::<(PinnedObjectId, u64)>(claims.targets.capacity())?,
                    )?;
                    add(
                        &mut self.measured,
                        bytes_for::<PinnedObjectId>(claims.pins.capacity())?,
                    )?;
                    add(
                        &mut self.measured,
                        tree::<PinnedObjectId, ()>(count)?
                            .checked_mul(2)
                            .ok_or(GraphRefusal::Overflow)?,
                    )?;
                } else {
                    self.next_phase(Phase::MeasureRaws);
                }
            }
            Phase::MeasureRaws => {
                let next = next_map(&source.raw_to_id, self.walker.after()).map(|(raw, _)| raw);
                match self.walker.advance(next, reserve, true)? {
                    WalkStep::Progress => {}
                    WalkStep::Item => {
                        let raw = &self.walker.last.as_ref().ok_or(GraphRefusal::Identity)?.raw;
                        let bytes = text_bytes(&raw.path)?
                            .checked_mul(6)
                            .ok_or(GraphRefusal::Overflow)?;
                        add(&mut self.measured, bytes)?;
                    }
                    WalkStep::End => {
                        if self.walker.release_one() {
                            self.walker = RawWalker::default();
                            self.next_phase(Phase::MeasureOwnedRows);
                        }
                    }
                }
            }
            Phase::MeasureOwnedRows => {
                if let Some((view, raws)) = next_map(&source.raw_ownership, self.last_view.as_ref())
                {
                    add(
                        &mut self.measured,
                        tree::<RawObjectInstance, ()>(raws.len())?
                            .checked_mul(3)
                            .ok_or(GraphRefusal::Overflow)?,
                    )?;
                    self.active_view = Some(*view);
                    self.phase = Phase::MeasureOwnedRaws;
                } else {
                    self.required = Some(self.measured);
                    self.next_phase(Phase::Admit);
                }
            }
            Phase::MeasureOwnedRaws => self.advance_owned_measure(source, reserve)?,
            Phase::Admit => {
                let required = self.required.ok_or(GraphRefusal::Identity)?;
                let header_bytes = std::mem::size_of::<Self>() + OWNED_ALLOCATION_PADDING;
                let backing = reserve
                    .reserve(
                        required
                            .checked_sub(header_bytes)
                            .ok_or(GraphRefusal::Overflow)?,
                    )
                    .map_err(GraphRefusal::Storage)?;
                self.backing = Some(backing);
                let mut output = PinnedObjects::empty();
                if output.copy_source.is_none() {
                    return Err(GraphRefusal::Identity);
                }
                output.next_id = source.next_id;
                output.overlay_uncertain = source.overlay_uncertain;
                output.changed.set(source.changed.get());
                output.revision = source.revision;
                output.copy_version = source.copy_version;
                self.output = Some(output);
                let skips = source
                    .ambiguous_keys
                    .len()
                    .checked_add(selection.rejected.len())
                    .ok_or(GraphRefusal::Overflow)?;
                self.skipped = Vec::with_capacity(skips);
                self.next_phase(Phase::IndexClaims);
            }
            Phase::IndexClaims => self.advance_claim_index(source, selection)?,
            Phase::IndexManifest => self.advance_raw_index(source, selection, reserve, true)?,
            Phase::IndexRaws => self.advance_raw_index(source, selection, reserve, false)?,
            Phase::Classify => {
                if let Some((id, entry)) = next_map(&source.by_id, self.last_id.as_ref()) {
                    self.last_id = Some(*id);
                    if self.keep_after_retirement(*id)
                        && selection.rejected.contains(&entry.raw.key)
                    {
                        self.rejected_ids.insert(*id);
                        self.output_mut()?.ambiguous_keys.insert(entry.raw.key);
                    }
                } else {
                    self.next_phase(Phase::Entries);
                }
            }
            Phase::Entries => {
                if let Some(copy) = &mut self.entry {
                    let original = source
                        .by_id
                        .get(&copy.id)
                        .ok_or(GraphRefusal::SourceChanged)?;
                    if copy.advance(original) {
                        let copy = self.entry.take().ok_or(GraphRefusal::Identity)?;
                        self.output_mut()?.by_id.insert(copy.id, copy.entry);
                    }
                } else if let Some((id, old)) = next_map(&source.by_id, self.last_id.as_ref()) {
                    self.last_id = Some(*id);
                    if self.keep_after_retirement(*id) && !self.rejected_ids.contains(id) {
                        self.entry = Some(EntryCopy::new(*id, old));
                    }
                } else {
                    self.next_phase(Phase::RawMap);
                }
            }
            Phase::RawMap => self.advance_raw_output(source, selection, reserve, false)?,
            Phase::Ownership => self.advance_ownership(source, selection)?,
            Phase::RawOwnership => self.advance_raw_output(source, selection, reserve, true)?,
            Phase::Refused => self.advance_refused(source)?,
            Phase::Rejected
            | Phase::ProvenCollision
            | Phase::Ambiguous
            | Phase::Published
            | Phase::Superseded
            | Phase::ApplyRejected => self.advance_sets(source, selection)?,
            Phase::Publish => {
                let next = next_set(
                    &self
                        .output
                        .as_ref()
                        .ok_or(GraphRefusal::Identity)?
                        .ambiguous_keys,
                    self.last_key.as_ref(),
                )
                .copied();
                if let Some(key) = next {
                    self.last_key = Some(key);
                    if self.output_mut()?.ambiguity_published.insert(key) {
                        self.skipped.push(ambiguous_identity_skip());
                    }
                } else {
                    let revision = source
                        .revision
                        .checked_add(self.retired_count)
                        .and_then(|rev| {
                            rev.checked_add(u64::try_from(selection.rejected.len()).ok()?)
                        })
                        .filter(|rev| *rev < u64::MAX)
                        .ok_or(GraphRefusal::SourceChanged)?;
                    self.output_mut()?.revision = revision;
                    self.phase = Phase::Ready;
                }
            }
            Phase::Ready => {}
            Phase::Rebinding
            | Phase::RebindAborted
            | Phase::Installed
            | Phase::Reclaim
            | Phase::Reclaimed => {
                return Err(GraphRefusal::Cancelled);
            }
        }
        Ok(())
    }

    /// Reclaims one leaf/node operation per credit. An unknown shared/Weak
    /// export owner refuses while retaining the paid original, then resumes
    /// with an actual live source alias or exclusive Arc::get_mut.
    pub(crate) fn reclaim(
        &mut self,
        source: Option<&PinnedObjects>,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        if self.rebind_owner.is_some() || self.rebind_old_pins.is_some() {
            return Err(GraphRefusal::Identity);
        }
        self.check_pool(selection, reserve)?;
        if let Some(fence) = self.fence {
            if fence.selection != selection.identity {
                return Err(GraphRefusal::Identity);
            }
            if let Some(source) = source {
                fence.check(source, selection)?;
            }
        }
        if self.phase == Phase::Reclaimed {
            return Ok(GraphStep::Ready);
        }
        self.phase = Phase::Reclaim;
        for _ in 0..work {
            self.reclaim_one(source, None, reserve)?;
            if self.phase == Phase::Reclaimed {
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }

    /// O(1) install sink: swaps the Ready copy (or the Rebinding loaned
    /// output) into the canonical, records the installed identity, and
    /// moves the output payment into the returned backing. The cursor's
    /// output now holds the old canonical for `reclaim_installed`.
    pub(crate) fn install_ready(
        &mut self,
        canonical: &mut PinnedObjects,
    ) -> Result<InstalledPinsBacking, GraphRefusal> {
        match self.phase {
            Phase::Ready if self.rebind_owner.is_none() => {}
            Phase::Rebinding if self.rebind_owner.is_some() => {}
            Phase::RebindAborted | Phase::Reclaim | Phase::Reclaimed | Phase::Installed => {
                return Err(GraphRefusal::Cancelled);
            }
            _ => return Err(GraphRefusal::Identity),
        }
        let output = self.output.as_mut().ok_or(GraphRefusal::Identity)?;
        std::mem::swap(output, canonical);
        self.installed = Some(canonical.copy_source.ok_or(GraphRefusal::Identity)?);
        self.phase = Phase::Installed;
        Ok(InstalledPinsBacking {
            claim_backing: self.claim_backing.take(),
            backing: self.backing.take(),
            header: self.header.take(),
        })
    }

    /// Reclaims the old canonical (held in `output` since `install_ready`)
    /// against the live installed canonical: live-aliased files are
    /// released, absent files move into the handoff, never dropped.
    pub(crate) fn reclaim_installed(
        &mut self,
        live: &PinnedObjects,
        selection: &ConservativePinSelection,
        handoff: &mut RetiredFileHandoff,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        if self.phase == Phase::Reclaimed {
            return Ok(GraphStep::Ready);
        }
        if self.phase != Phase::Installed
            || live.copy_source != self.installed
            || self.rebind_owner.is_some()
        {
            return Err(GraphRefusal::Identity);
        }
        self.check_pool(selection, reserve)?;
        for _ in 0..work {
            self.reclaim_one(Some(live), Some(&mut *handoff), reserve)?;
            if self.phase == Phase::Reclaimed {
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }

    pub(super) fn reclaim_one(
        &mut self,
        source: Option<&PinnedObjects>,
        handoff: Option<&mut RetiredFileHandoff>,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        if let Some(entry) = &mut self.reclaim_entry {
            let done = match handoff {
                Some(handoff) => entry.advance_installed(source, handoff, reserve)?,
                None => entry.advance(source)?,
            };
            if done {
                self.reclaim_entry = None;
            }
            return Ok(());
        }
        if let Some(copy) = self.entry.take() {
            self.reclaim_entry = Some(EntryReclaim::new(copy.id, copy.entry));
            return Ok(());
        }
        match self.reclaim_phase {
            0 => {
                if !self.walker.release_one() {
                    return Ok(());
                }
                self.reclaim_phase += 1;
            }
            1 => {
                if self.raw_copy.take().is_some() {
                    return Ok(());
                }
                self.reclaim_phase += 1;
            }
            2 => {
                if let Some((_, claims)) = &mut self.claims {
                    if claims.tables.capacity() > 0 {
                        drop(std::mem::take(&mut claims.tables));
                    } else if claims.targets.capacity() > 0 {
                        drop(std::mem::take(&mut claims.targets));
                    } else if claims.pins.capacity() > 0 {
                        drop(std::mem::take(&mut claims.pins));
                    } else {
                        self.claims = None;
                    }
                    return Ok(());
                }
                self.reclaim_phase = self.after_claim_reclaim;
                self.after_claim_reclaim = 3;
            }
            3 => {
                if let Some((id, entry)) =
                    self.output.as_mut().and_then(|pins| pins.by_id.pop_first())
                {
                    self.reclaim_entry = Some(EntryReclaim::new(id, entry));
                } else {
                    if let Some(pins) = &mut self.output {
                        drop(std::mem::take(&mut pins.by_id));
                    }
                    self.reclaim_phase += 1;
                }
            }
            4 => {
                if let Some(pins) = &mut self.output {
                    if pins.raw_to_id.pop_first().is_some() {
                        return Ok(());
                    }
                    drop(std::mem::take(&mut pins.raw_to_id));
                }
                self.reclaim_phase += 1;
            }
            5 => {
                if self.claims.is_none()
                    && let Some(pair) = self
                        .output
                        .as_mut()
                        .and_then(|pins| pins.ownership.pop_first())
                {
                    self.claims = Some(pair);
                    self.reclaim_phase = 2;
                    // Return to ownership, rather than restart by-id/raws,
                    // after this row's three primitive Vec leaves.
                    self.after_claim_reclaim = 5;
                    return Ok(());
                }
                if let Some(pins) = &mut self.output {
                    drop(std::mem::take(&mut pins.ownership));
                }
                self.reclaim_phase += 1;
            }
            6 => {
                if let Some(pins) = &mut self.output
                    && let Some(view) = pins.raw_ownership.first_key_value().map(|(view, _)| *view)
                {
                    let raws = pins
                        .raw_ownership
                        .get_mut(&view)
                        .ok_or(GraphRefusal::Identity)?;
                    if raws.pop_first().is_none() {
                        // The inner set is now actually empty. Removing the
                        // outer node cannot hide another raw/String drop.
                        pins.raw_ownership.remove(&view);
                    }
                    return Ok(());
                }
                if let Some(pins) = &mut self.output {
                    drop(std::mem::take(&mut pins.raw_ownership));
                }
                self.reclaim_phase += 1;
            }
            7..=9 => {
                if let Some(pins) = &mut self.output {
                    let set = match self.reclaim_phase {
                        7 => &mut pins.rejected_keys,
                        8 => &mut pins.ambiguous_keys,
                        _ => &mut pins.ambiguity_published,
                    };
                    if set.pop_first().is_some() {
                        return Ok(());
                    }
                    drop(std::mem::take(set));
                }
                self.reclaim_phase += 1;
            }
            10..=12 => {
                let set = match self.reclaim_phase {
                    10 => &mut self.removed_ids,
                    11 => &mut self.retained_ids,
                    _ => &mut self.rejected_ids,
                };
                if set.pop_first().is_none() {
                    // len==0 can still retain a real root allocation.
                    drop(std::mem::take(set));
                    self.reclaim_phase += 1;
                }
            }
            13..=14 => {
                let set = if self.reclaim_phase == 13 {
                    &mut self.removed_raws
                } else {
                    &mut self.retained_raws
                };
                if set.pop_first().is_none() {
                    // len==0 can still retain a real root allocation.
                    drop(std::mem::take(set));
                    self.reclaim_phase += 1;
                }
            }
            15 => {
                if let Some(skip) = &mut self.skipped_leaf {
                    if skip.subject.capacity() > 0 {
                        drop(std::mem::take(&mut skip.subject));
                    } else if skip.reason.capacity() > 0 {
                        drop(std::mem::take(&mut skip.reason));
                    } else {
                        self.skipped_leaf = None;
                    }
                } else if let Some(skip) = self.skipped.pop() {
                    self.skipped_leaf = Some(skip);
                } else {
                    self.reclaim_phase += 1;
                }
            }
            16 => {
                drop(std::mem::take(&mut self.skipped));
                self.reclaim_phase += 1;
            }
            17 => {
                self.output = None;
                self.reclaim_phase += 1;
            }
            18 => {
                self.claim_backing = None;
                self.reclaim_phase += 1;
            }
            19 => {
                self.backing = None;
                self.reclaim_phase += 1;
            }
            _ => {
                self.header = None;
                self.phase = Phase::Reclaimed;
            }
        }
        Ok(())
    }
}
