//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity/conservative_copy.rs

use super::*;

impl PinnedConservativeCursor {
    pub(crate) fn new() -> Self {
        Self {
            phase: Phase::New,
            fence: None,
            required: None,
            measured: 0,
            output: None,
            skipped: Vec::new(),
            removed_ids: BTreeSet::new(),
            retained_ids: BTreeSet::new(),
            rejected_ids: BTreeSet::new(),
            removed_raws: BTreeSet::new(),
            retained_raws: BTreeSet::new(),
            walker: RawWalker::default(),
            raw_copy: None,
            raw_action: false,
            entry: None,
            reclaim_entry: None,
            claims: None,
            skipped_leaf: None,
            last_id: None,
            last_view: None,
            active_view: None,
            last_key: None,
            last_refused: None,
            bucket: 0,
            index: 0,
            retired_count: 0,
            reclaim_phase: 0,
            after_claim_reclaim: 3,
            rebind_owner: None,
            installed: None,
            rebind_old_pins: None,
            rebind_complete: false,
            claim_backing: None,
            backing: None,
            header: None,
        }
    }

    pub(crate) fn pinned(&self) -> Option<&PinnedObjects> {
        // A completed bind keeps the Ready-style borrow while the loan is
        // outstanding; partial mid-bind claims stay hidden as before.
        (self.phase == Phase::Ready
            || (self.phase == Phase::Rebinding
                && self.rebind_complete
                && self.rebind_owner.is_some()))
        .then_some(self.output.as_ref())
        .flatten()
    }

    pub(crate) fn skipped(&self) -> Option<&[Skipped]> {
        (self.phase == Phase::Ready).then_some(self.skipped.as_slice())
    }

    /// The copy output while the rebind loan is outstanding. `Some` only
    /// in `Phase::Rebinding`: the graph's Plan/Facts read the loaned
    /// output through this, never through `pinned()`.
    pub(crate) fn loaned_output(&self) -> Option<&PinnedObjects> {
        (self.phase == Phase::Rebinding)
            .then_some(self.output.as_ref())
            .flatten()
    }

    /// Upper bound on retired files the installed reclaim must hand off:
    /// removed plus rejected entry ids. `Some` only in `Ready`/`Rebinding`.
    pub(crate) fn retired_entry_count(&self) -> Option<usize> {
        if !matches!(self.phase, Phase::Ready | Phase::Rebinding) {
            return None;
        }
        Some(
            self.removed_ids
                .len()
                .saturating_add(self.rejected_ids.len()),
        )
    }

    pub(crate) fn required_bytes(&self) -> Option<usize> {
        self.required
    }

    pub(super) fn check_pool(
        &self,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        if !reserve.covers(&selection.storage, 0)
            || self
                .header
                .as_ref()
                .is_some_and(|lease| !reserve.covers(lease, 0))
            || self
                .backing
                .as_ref()
                .is_some_and(|lease| !reserve.covers(lease, 0))
            || self
                .claim_backing
                .as_ref()
                .is_some_and(|lease| !reserve.covers(lease, 0))
        {
            return Err(GraphRefusal::Identity);
        }
        Ok(())
    }

    pub(super) fn keep_after_retirement(&self, id: PinnedObjectId) -> bool {
        !self.removed_ids.contains(&id) || self.retained_ids.contains(&id)
    }

    pub(super) fn output_mut(&mut self) -> Result<&mut PinnedObjects, GraphRefusal> {
        self.output.as_mut().ok_or(GraphRefusal::Identity)
    }

    pub(super) fn next_phase(&mut self, next: Phase) {
        self.phase = next;
        self.last_id = None;
        self.last_view = None;
        self.active_view = None;
        self.last_key = None;
        self.last_refused = None;
        self.index = 0;
        self.bucket = 0;
    }

    pub(super) fn initial_bound(
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<usize, GraphRefusal> {
        let mut total = std::mem::size_of::<Self>() + OWNED_ALLOCATION_PADDING;
        add(
            &mut total,
            tree::<PinnedObjectId, Entry>(source.by_id.len())?,
        )?;
        add(
            &mut total,
            tree::<RawObjectInstance, PinnedObjectId>(source.raw_to_id.len())?,
        )?;
        add(
            &mut total,
            tree::<ProcessViewId, ViewClaims>(source.ownership.len())?,
        )?;
        add(
            &mut total,
            tree::<ProcessViewId, ScanCustody>(source.raw_ownership.len())?,
        )?;
        let keys = source
            .ambiguous_keys
            .len()
            .checked_add(selection.rejected.len())
            .ok_or(GraphRefusal::Overflow)?;
        add(
            &mut total,
            tree::<(ProcessViewId, ObjectKey), ()>(source.refused_keys.len())?,
        )?;
        add(
            &mut total,
            tree::<ObjectKey, ()>(
                source
                    .rejected_keys
                    .len()
                    .checked_add(selection.rejected.len())
                    .ok_or(GraphRefusal::Overflow)?,
            )?,
        )?;
        add(
            &mut total,
            tree::<ObjectKey, ()>(source.proven_collision_keys.len())?,
        )?;
        add(&mut total, tree::<ObjectKey, ()>(keys)?)?;
        add(
            &mut total,
            tree::<ObjectKey, ()>(source.superseded_keys.len())?,
        )?;
        add(
            &mut total,
            tree::<ObjectKey, ()>(
                source
                    .ambiguity_published
                    .len()
                    .checked_add(keys)
                    .ok_or(GraphRefusal::Overflow)?,
            )?,
        )?;
        add(&mut total, bytes_for::<Skipped>(keys)?)?;
        add(
            &mut total,
            keys.checked_mul(
                AMBIGUOUS_SUBJECT.len() + AMBIGUOUS_REASON.len() + 2 * OWNED_ALLOCATION_PADDING,
            )
            .ok_or(GraphRefusal::Overflow)?,
        )?;
        // Removed/retained/rejected ID indexes, manifest raw aliases, and
        // paid raw resume/output scratch can coexist with the output.
        add(&mut total, tree::<PinnedObjectId, ()>(source.by_id.len())?)?;
        add(
            &mut total,
            tree::<PinnedObjectId, ()>(source.raw_to_id.len())?,
        )?;
        add(
            &mut total,
            tree::<RawObjectInstance, ()>(source.raw_to_id.len())?,
        )?;
        Ok(total)
    }

    pub(super) fn advance_owned_measure(
        &mut self,
        source: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        if let Some(view) = self.active_view {
            let originals = source
                .raw_ownership
                .get(&view)
                .ok_or(GraphRefusal::SourceChanged)?;
            let next = next_set(originals, self.walker.after());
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
                        self.last_view = Some(view);
                        self.active_view = None;
                        self.phase = Phase::MeasureOwnedRows;
                    }
                }
            }
        } else {
            return Err(GraphRefusal::Identity);
        }
        Ok(())
    }

    pub(super) fn advance_claim_index(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<(), GraphRefusal> {
        if let Some(view) = self.active_view {
            let claims = source
                .ownership
                .get(&view)
                .ok_or(GraphRefusal::SourceChanged)?;
            if let Some(id) = claim_id(claims, self.bucket, self.index) {
                if selection.retires(source, view) {
                    self.removed_ids.insert(id);
                } else {
                    self.retained_ids.insert(id);
                }
                self.index += 1;
            } else if self.bucket < 2 {
                self.bucket += 1;
                self.index = 0;
            } else {
                self.last_view = Some(view);
                self.active_view = None;
                self.bucket = 0;
                self.index = 0;
            }
        } else if let Some((view, _)) = next_map(&source.ownership, self.last_view.as_ref()) {
            self.active_view = Some(*view);
            if selection.retires(source, *view) {
                self.retired_count = self
                    .retired_count
                    .checked_add(1)
                    .ok_or(GraphRefusal::Overflow)?;
            }
        } else {
            self.next_phase(Phase::IndexManifest);
        }
        Ok(())
    }

    pub(super) fn advance_raw_index(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
        manifest: bool,
    ) -> Result<(), GraphRefusal> {
        if !manifest && self.active_view.is_none() {
            if let Some((view, _)) = next_map(&source.raw_ownership, self.last_view.as_ref()) {
                self.active_view = Some(*view);
            } else {
                self.next_phase(Phase::Classify);
            }
            return Ok(());
        }
        if self.raw_action {
            let raw = self.walker.after().ok_or(GraphRefusal::Identity)?;
            if let Some(copy) = copy_raw(&mut self.raw_copy, raw) {
                if manifest
                    || !selection.retires(source, self.active_view.ok_or(GraphRefusal::Identity)?)
                {
                    self.retained_raws.insert(copy);
                } else {
                    self.removed_raws.insert(copy);
                }
                self.raw_action = false;
            }
            return Ok(());
        }
        let next = if manifest {
            next_map(&source.raw_to_id, self.walker.after()).map(|(raw, _)| raw)
        } else {
            next_set(
                source
                    .raw_ownership
                    .get(&self.active_view.ok_or(GraphRefusal::Identity)?)
                    .ok_or(GraphRefusal::SourceChanged)?,
                self.walker.after(),
            )
        };
        match self.walker.advance(next, reserve, false)? {
            WalkStep::Progress => {}
            WalkStep::Item => {
                let raw = self.walker.after().ok_or(GraphRefusal::Identity)?;
                if !manifest || raw.mount_namespace.is_none() {
                    if manifest {
                        let id = *source
                            .raw_to_id
                            .get(raw)
                            .ok_or(GraphRefusal::SourceChanged)?;
                        self.retained_ids.insert(id);
                    }
                    self.raw_action = true;
                }
            }
            WalkStep::End => {
                if self.walker.release_one() {
                    self.walker = RawWalker::default();
                    if manifest {
                        self.next_phase(Phase::IndexRaws);
                    } else {
                        self.last_view = self.active_view.take();
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn advance_raw_output(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
        reserve: &SemanticResourceReserver,
        owned: bool,
    ) -> Result<(), GraphRefusal> {
        if owned && self.active_view.is_none() {
            if let Some((view, custody)) = next_map(&source.raw_ownership, self.last_view.as_ref())
            {
                // Every retired view's custody ends, claims or not (the
                // copy carries nothing: `remove_view_except` with an
                // empty keep), so a claimless retired set never rides
                // into the replay as fresh proof.
                if selection.retired().contains(view) {
                    self.last_view = Some(*view);
                } else {
                    self.active_view = Some(*view);
                    // The copy keeps the source set's generation tag:
                    // carry never becomes fresh through a copy.
                    let generation = custody.generation();
                    self.output_mut()?
                        .raw_ownership
                        .insert(*view, ScanCustody::empty(generation));
                }
            } else {
                // Refusal history replays before rejections: the
                // Refused phase copies every refused pair (retired
                // views' included — a refusal is key-level evidence
                // that later filings and pairings still consult),
                // then hands to Rejected.
                self.next_phase(Phase::Refused);
            }
            return Ok(());
        }
        if self.raw_action {
            let raw = self.walker.after().ok_or(GraphRefusal::Identity)?;
            if let Some(copy) = copy_raw(&mut self.raw_copy, raw) {
                if owned {
                    let view = self.active_view.ok_or(GraphRefusal::Identity)?;
                    self.output_mut()?
                        .raw_ownership
                        .get_mut(&view)
                        .ok_or(GraphRefusal::Identity)?
                        .copy_row(copy);
                } else {
                    let id = *source
                        .raw_to_id
                        .get(raw)
                        .ok_or(GraphRefusal::SourceChanged)?;
                    self.output_mut()?.raw_to_id.insert(copy, id);
                }
                self.raw_action = false;
            }
            return Ok(());
        }
        let next = if owned {
            next_set(
                source
                    .raw_ownership
                    .get(&self.active_view.ok_or(GraphRefusal::Identity)?)
                    .ok_or(GraphRefusal::SourceChanged)?,
                self.walker.after(),
            )
        } else {
            next_map(&source.raw_to_id, self.walker.after()).map(|(raw, _)| raw)
        };
        match self.walker.advance(next, reserve, false)? {
            WalkStep::Progress => {}
            WalkStep::Item => {
                let raw = self.walker.after().ok_or(GraphRefusal::Identity)?;
                let keep = if owned {
                    !selection.rejected.contains(&raw.key)
                } else {
                    let id = *source
                        .raw_to_id
                        .get(raw)
                        .ok_or(GraphRefusal::SourceChanged)?;
                    self.keep_after_retirement(id)
                        && !self.rejected_ids.contains(&id)
                        && !selection.rejected.contains(&raw.key)
                        && (!self.removed_raws.contains(raw) || self.retained_raws.contains(raw))
                };
                self.raw_action = keep;
            }
            WalkStep::End => {
                if self.walker.release_one() {
                    self.walker = RawWalker::default();
                    if owned {
                        self.last_view = self.active_view.take();
                    } else {
                        self.next_phase(Phase::Ownership);
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn advance_ownership(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<(), GraphRefusal> {
        if let Some((view, copied)) = &mut self.claims {
            let original = source
                .ownership
                .get(view)
                .ok_or(GraphRefusal::SourceChanged)?;
            if let Some(id) = claim_id(original, self.bucket, self.index) {
                if !self.rejected_ids.contains(&id) {
                    match self.bucket {
                        0 => copied.tables.push(id),
                        1 => copied.targets.push(original.targets[self.index]),
                        _ => copied.pins.push(id),
                    }
                }
                self.index += 1;
            } else if self.bucket < 2 {
                self.bucket += 1;
                self.index = 0;
            } else {
                let (view, copied) = self.claims.take().ok_or(GraphRefusal::Identity)?;
                self.output_mut()?.ownership.insert(view, copied);
                self.last_view = Some(view);
                self.bucket = 0;
                self.index = 0;
            }
        } else if let Some((view, claims)) = next_map(&source.ownership, self.last_view.as_ref()) {
            if selection.retires(source, *view) {
                self.last_view = Some(*view);
            } else {
                self.claims = Some((
                    *view,
                    ViewClaims {
                        tables: Vec::with_capacity(claims.tables.len()),
                        targets: Vec::with_capacity(claims.targets.len()),
                        pins: Vec::with_capacity(claims.pins.len()),
                    },
                ));
            }
        } else {
            self.next_phase(Phase::RawOwnership);
        }
        Ok(())
    }

    pub(super) fn advance_refused(&mut self, source: &PinnedObjects) -> Result<(), GraphRefusal> {
        if let Some(pair) = next_set(&source.refused_keys, self.last_refused.as_ref()).copied() {
            self.last_refused = Some(pair);
            self.output_mut()?.refused_keys.insert(pair);
        } else {
            self.next_phase(Phase::Rejected);
        }
        Ok(())
    }

    pub(super) fn advance_sets(
        &mut self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<(), GraphRefusal> {
        let original = match self.phase {
            Phase::Rejected => &source.rejected_keys,
            Phase::ProvenCollision => &source.proven_collision_keys,
            Phase::Ambiguous => &source.ambiguous_keys,
            Phase::Published => &source.ambiguity_published,
            Phase::Superseded => &source.superseded_keys,
            Phase::ApplyRejected => &selection.rejected,
            _ => return Err(GraphRefusal::Identity),
        };
        if let Some(key) = next_set(original, self.last_key.as_ref()).copied() {
            self.last_key = Some(key);
            match self.phase {
                Phase::Rejected | Phase::ApplyRejected => {
                    self.output_mut()?.rejected_keys.insert(key);
                }
                Phase::ProvenCollision => {
                    self.output_mut()?.proven_collision_keys.insert(key);
                }
                Phase::Ambiguous => {
                    self.output_mut()?.ambiguous_keys.insert(key);
                }
                Phase::Published => {
                    self.output_mut()?.ambiguity_published.insert(key);
                }
                Phase::Superseded => {
                    self.output_mut()?.superseded_keys.insert(key);
                }
                _ => return Err(GraphRefusal::Identity),
            }
            if self.phase == Phase::ApplyRejected && source.rejected_keys.contains(&key) {
                self.output_mut()?.ambiguous_keys.insert(key);
            }
        } else {
            if self.phase == Phase::Superseded {
                // One for each changed copy that has hooks: a few at the most.
                self.output_mut()?.proven_copies = source.proven_copies.clone();
            }
            self.next_phase(match self.phase {
                Phase::Rejected => Phase::ProvenCollision,
                Phase::ProvenCollision => Phase::Ambiguous,
                Phase::Ambiguous => Phase::Published,
                Phase::Published => Phase::Superseded,
                Phase::Superseded => Phase::ApplyRejected,
                _ => Phase::Publish,
            });
        }
        Ok(())
    }
}
