//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity/conservative_copy/scanned_rebind.rs

use super::*;

impl ScannedRebindCursor {
    pub(in crate::discovery::identity::conservative_copy) fn admit(
        &mut self,
        pins: &mut PinnedConservativeCursor,
        input: &mut Option<RetainedScannedInputs>,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        let original = input.as_ref().ok_or(GraphRefusal::Identity)?;
        if !reserve.covers(
            &original.storage,
            self.input_required.ok_or(GraphRefusal::Identity)?,
        ) {
            return Err(GraphRefusal::Identity);
        }
        let output_bytes = self
            .extra_bytes
            .checked_sub(self.header_bytes)
            .ok_or(GraphRefusal::Overflow)?;
        // Both reservations are local until ALL precharges succeed.
        // A second refusal refunds no live input/claim allocation.
        let output = reserve
            .reserve(output_bytes)
            .map_err(GraphRefusal::Storage)?;
        let claims = reserve
            .reserve(self.claim_required.ok_or(GraphRefusal::Identity)?)
            .map_err(GraphRefusal::Storage)?;
        let updated = self
            .fence
            .ok_or(GraphRefusal::Identity)?
            .version
            .checked_add(2)
            .filter(|version| *version < u64::MAX)
            .ok_or(GraphRefusal::SourceChanged)?;
        let original = input.take().ok_or(GraphRefusal::Identity)?;
        let capacity = original.rows.len();
        let identity = original.identity;
        self.originals = Some(original.rows.into_iter());
        self.input_storage = Some(original.storage);
        self.output_storage = Some(output);
        // The candidate, not this module cursor, owns payment for ALL
        // appended/reset-derived claim backing before the first write.
        pins.claim_backing = Some(claims);
        pins.rebind_owner = Some(identity);
        pins.rebind_complete = false;
        pins.phase = Phase::Rebinding;
        pins.output
            .as_mut()
            .ok_or(GraphRefusal::Identity)?
            .copy_version = updated;
        self.fence.as_mut().ok_or(GraphRefusal::Identity)?.version = updated;
        self.taken = true;
        self.modules = Vec::with_capacity(capacity);
        self.skipped = Vec::with_capacity(self.max_skips);
        self.last_view = None;
        self.phase = BindPhase::Reset;
        Ok(())
    }

    pub(in crate::discovery::identity::conservative_copy) fn reset_one(
        &mut self,
        pins: &mut PinnedObjects,
    ) {
        if let Some((view, _)) = next_map(&pins.ownership, self.last_view.as_ref()) {
            let view = *view;
            if let Some(claims) = pins.ownership.get_mut(&view) {
                // Both element types are Copy/no-drop. Capacity stays
                // owned/paid; one original ownership row per credit.
                claims.tables.clear();
                claims.targets.clear();
            }
            self.last_view = Some(view);
        } else {
            self.last_view = None;
            self.bucket = 0;
            self.phase = BindPhase::Grow;
        }
    }

    pub(in crate::discovery::identity::conservative_copy) fn grow_one(
        &mut self,
        pins: &mut PinnedObjects,
        old_prefix: &mut Option<(ProcessViewId, std::vec::IntoIter<PinnedObjectId>)>,
    ) -> Result<(), GraphRefusal> {
        if let Some((view, original)) = old_prefix.as_mut() {
            let view = *view;
            if let Some(id) = original.next() {
                pins.ownership
                    .get_mut(&view)
                    .ok_or(GraphRefusal::Identity)?
                    .pins
                    .push(id);
            } else {
                // Empty iterator: only its original scalar backing dies.
                // It stayed H1-owned and base-paid throughout transfer.
                drop(old_prefix.take());
                self.last_view = Some(view);
                self.bucket = 0;
            }
            return Ok(());
        }
        let Some((view, growth)) = next_map(&self.growth, self.last_view.as_ref()) else {
            self.phase = BindPhase::NextModule;
            return Ok(());
        };
        let view = *view;
        if let Some(old) = pins.ownership.get_mut(&view) {
            match self.bucket {
                // These vectors were cleared one row at a time first;
                // they carry no populated prefix into reserve_exact.
                0 if old.tables.capacity() < growth.tables => {
                    old.tables.reserve_exact(growth.tables)
                }
                1 if old.targets.capacity() < growth.targets => {
                    old.targets.reserve_exact(growth.targets)
                }
                2 => {
                    let wanted = old
                        .pins
                        .len()
                        .checked_add(growth.pins)
                        .ok_or(GraphRefusal::Overflow)?;
                    if old.pins.capacity() < wanted {
                        let fresh = Vec::with_capacity(wanted);
                        let original = std::mem::replace(&mut old.pins, fresh);
                        *old_prefix = Some((view, original.into_iter()));
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        if self.bucket == 2 {
            self.last_view = Some(view);
            self.bucket = 0;
        } else {
            self.bucket += 1;
        }
        Ok(())
    }

    pub(in crate::discovery::identity::conservative_copy) fn resolve_normalized(
        &mut self,
        pins: &PinnedObjects,
        key: ObjectKey,
    ) -> Result<Option<PinnedObjectId>, GraphRefusal> {
        let Some(path) = self.normalized.take() else {
            return Ok(None);
        };
        let module = self.module.as_ref().ok_or(GraphRefusal::Identity)?;
        #[expect(
            clippy::disallowed_fields,
            reason = "the numbers of a scan, looked up among those of that scan"
        )]
        let raw = RawObjectInstance {
            mount_namespace: Some(module.mount_namespace),
            key,
            path,
            prearm: false,
            // The proof marker exactly like
            // `RawObjectInstance::scanned`: the provider row
            // of a pre-copy-up module files pre, dependency
            // entries file plain.
            pre_copy_up: module.pre_copy_up.is_some() && key == module.key,
        };
        Ok(pins.raw_to_id.get(&raw).copied())
    }

    pub(in crate::discovery::identity::conservative_copy) fn bind_one(
        &mut self,
        pins: &mut PinnedObjects,
        old_pin_prefix: &mut Option<(ProcessViewId, std::vec::IntoIter<PinnedObjectId>)>,
        authority: &ClaimAuthority,
    ) -> Result<(), GraphRefusal> {
        match self.phase {
            BindPhase::Reset => self.reset_one(pins),
            BindPhase::Grow => self.grow_one(pins, old_pin_prefix)?,
            BindPhase::NextModule => {
                if let Some(module) = self
                    .originals
                    .as_mut()
                    .ok_or(GraphRefusal::Identity)?
                    .next()
                {
                    self.module = Some(module);
                    self.object = None;
                    self.table_pos = 0;
                    self.item_pos = 0;
                    self.phase = BindPhase::ProviderStart;
                } else {
                    self.completed = true;
                    self.phase = BindPhase::Ready;
                }
            }
            BindPhase::ProviderStart => {
                let original = &self.module.as_ref().ok_or(GraphRefusal::Identity)?.path;
                self.normalize = Normalize::new(original);
                if self.normalize.is_some() {
                    self.phase = BindPhase::ProviderNormalize;
                } else {
                    self.skip_reason = MODULE_MISSING;
                    self.phase = BindPhase::ModuleSkip;
                }
            }
            BindPhase::ProviderNormalize | BindPhase::EntryNormalize => {
                let provider = self.phase == BindPhase::ProviderNormalize;
                let original = if provider {
                    self.module.as_ref().map(|module| module.path.as_str())
                } else {
                    self.entry.as_ref().map(|entry| entry.object_path.as_str())
                }
                .ok_or(GraphRefusal::Identity)?;
                if self
                    .normalize
                    .as_mut()
                    .ok_or(GraphRefusal::Identity)?
                    .advance(original)
                {
                    let mut normalized = self.normalize.take().ok_or(GraphRefusal::Identity)?;
                    self.normalized = Some(std::mem::take(&mut normalized.path));
                    // Only its primitive stack backing remains here.
                    drop(normalized);
                    self.phase = if provider {
                        BindPhase::ProviderResolve
                    } else {
                        BindPhase::EntryResolve
                    };
                }
            }
            BindPhase::ProviderResolve => {
                #[expect(
                    clippy::disallowed_fields,
                    reason = "the numbers of a scan, looked up among those of that scan"
                )]
                let key = self.module.as_ref().ok_or(GraphRefusal::Identity)?.key;
                // A rejected module key never binds, even when its
                // plain raw still resolves to the witness-kept
                // pre-copy-up file: the key failed closed, so no
                // identity under it is comparable. The
                // collected-graph seal carries no engine pre-filter,
                // so the choke refuses here for every sealed input,
                // exactly like `bind_scanned_modules`.
                if pins.rejects(key) {
                    drop(self.normalized.take());
                    self.skip_reason = MODULE_MISSING;
                    self.phase = BindPhase::ModuleSkip;
                    return Ok(());
                }
                match self.resolve_normalized(pins, key)? {
                    None => {
                        self.skip_reason = MODULE_MISSING;
                        self.phase = BindPhase::ModuleSkip;
                    }
                    Some(object) => {
                        let old = pins.by_id.get(&object).ok_or(GraphRefusal::SourceChanged)?;
                        let module = self.module.as_ref().ok_or(GraphRefusal::Identity)?;
                        if module.decoder_abi.is_some_and(|decoded| decoded != old.abi) {
                            self.skip_reason = MODULE_ABI;
                            self.phase = BindPhase::ModuleSkip;
                        } else {
                            self.object = Some(object);
                            self.entry_objects = Vec::with_capacity(module.tables.len());
                            self.forward_verified = Vec::with_capacity(module.tables.len());
                            self.table_pos = 0;
                            self.phase = BindPhase::TableStart;
                        }
                    }
                }
            }
            BindPhase::ModuleSkip => {
                if self.skip_copy.is_none() {
                    self.skip_copy = Some(SkipCopy::new());
                } else {
                    // A run-persistent learned module that cannot
                    // bind names the finite learned-tables row: its
                    // path-carrying skip would collapse to the
                    // generic discovery row and hide which capture
                    // input lost its tables. Same row as
                    // `learned_table_unbound_skip`, copied bounded.
                    let learned = self.module.as_ref().is_some_and(|module| {
                        module.view == crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID
                    });
                    let done = if learned {
                        self.skip_copy
                            .as_mut()
                            .ok_or(GraphRefusal::Identity)?
                            .advance(
                                crate::render::LEARNED_SKIP_SUBJECT,
                                crate::report_reasons::LEARNED_TABLE_UNBOUND_REASON,
                                "",
                            )
                    } else {
                        let subject = &self.module.as_ref().ok_or(GraphRefusal::Identity)?.path;
                        self.skip_copy
                            .as_mut()
                            .ok_or(GraphRefusal::Identity)?
                            .advance(subject, "", self.skip_reason)
                    };
                    if done {
                        let skip = self.skip_copy.take().ok_or(GraphRefusal::Identity)?.skip;
                        self.skipped.push(skip);
                        self.module.take().ok_or(GraphRefusal::Identity)?;
                        self.phase = BindPhase::NextModule;
                    }
                }
            }
            BindPhase::TableStart => {
                let module = self.module.as_mut().ok_or(GraphRefusal::Identity)?;
                if let Some(table) = module.tables.get_mut(self.table_pos) {
                    let count = table.entries.len();
                    self.entries = Some(std::mem::take(&mut table.entries).into_iter());
                    table.entries = Vec::with_capacity(count);
                    self.ids = Vec::with_capacity(count);
                    self.verified = Vec::with_capacity(count);
                    let wanted = table
                        .unpinned
                        .len()
                        .checked_add(count)
                        .ok_or(GraphRefusal::Overflow)?;
                    if table.unpinned.capacity() < wanted {
                        let fresh = Vec::with_capacity(wanted);
                        let original = std::mem::replace(&mut table.unpinned, fresh);
                        self.old_skips = Some(original.into_iter());
                        self.phase = BindPhase::MoveSkips;
                    } else {
                        self.phase = BindPhase::NextEntry;
                    }
                } else {
                    self.table_pos = 0;
                    self.phase = BindPhase::ClaimTables;
                }
            }
            BindPhase::MoveSkips => {
                let original = self.old_skips.as_mut().ok_or(GraphRefusal::Identity)?;
                if let Some(skip) = original.next() {
                    self.module
                        .as_mut()
                        .and_then(|module| module.tables.get_mut(self.table_pos))
                        .ok_or(GraphRefusal::Identity)?
                        .unpinned
                        .push(skip);
                } else {
                    // Every original record has moved; dropping this
                    // empty iterator frees only the old Vec allocation.
                    drop(self.old_skips.take());
                    self.phase = BindPhase::NextEntry;
                }
            }
            BindPhase::NextEntry => {
                if let Some(entry) = self.entries.as_mut().ok_or(GraphRefusal::Identity)?.next() {
                    self.normalize = Normalize::new(&entry.object_path);
                    self.entry = Some(entry);
                    self.phase = if self.normalize.is_some() {
                        BindPhase::EntryNormalize
                    } else {
                        BindPhase::EntryResolve
                    };
                } else {
                    self.phase = BindPhase::FinishTable;
                }
            }
            BindPhase::EntryResolve => {
                let key = self.entry.as_ref().ok_or(GraphRefusal::Identity)?.object;
                #[expect(
                    clippy::disallowed_fields,
                    reason = "the numbers of a scan, looked up among those of that scan"
                )]
                let module_key = self.module.as_ref().ok_or(GraphRefusal::Identity)?.key;
                // A rejected dependency key never binds, even when
                // its plain raw still resolves to the witness-kept
                // pre-copy-up file: binding it would credit calls at
                // the unproven file's offsets under the kept file's
                // name. Same-file entries are exempt: a rejected
                // module key drops the whole module above.
                if key != module_key && pins.rejects(key) {
                    drop(self.normalized.take());
                    self.skip_reason = ENTRY_MISSING;
                    self.phase = BindPhase::EntrySkip;
                    return Ok(());
                }
                let candidate = self.resolve_normalized(pins, key)?;
                let provider = self.object.ok_or(GraphRefusal::Identity)?;
                let compatible = candidate.is_some_and(|target| {
                    matches!((pins.abi_for(target), pins.abi_for(provider)),
                            (Some(target), Some(provider)) if target == provider)
                });
                if compatible {
                    let id = candidate.ok_or(GraphRefusal::Identity)?;
                    // Same forward check as `bind_scanned_modules`:
                    // a cross-object getter forward must resolve
                    // by name in the pinned target's own exports.
                    let entry = self.entry.as_ref().ok_or(GraphRefusal::Identity)?;
                    if entry.object != module_key
                        && forwardable_getter(entry.name)
                        && !forwarded_bootstrap_verified(entry, &pins.exports_for(id))
                    {
                        self.skip_reason = unverified_forward_refusal(entry.name);
                        self.phase = BindPhase::EntrySkip;
                        return Ok(());
                    }
                    // The same per-entry forward proof as
                    // `bind_scanned_modules`: the
                    // standard-layout core exempts only
                    // forwards this check proved.
                    let verified = entry.object != module_key
                        && forwarded_bootstrap_verified(entry, &pins.exports_for(id));
                    self.ids.push(id);
                    self.verified.push(verified);
                    let entry = self.entry.take().ok_or(GraphRefusal::Identity)?;
                    self.module
                        .as_mut()
                        .and_then(|module| module.tables.get_mut(self.table_pos))
                        .ok_or(GraphRefusal::Identity)?
                        .entries
                        .push(entry);
                    self.phase = BindPhase::NextEntry;
                } else {
                    self.skip_reason = if candidate.is_some() {
                        ENTRY_ABI
                    } else {
                        ENTRY_MISSING
                    };
                    self.phase = BindPhase::EntrySkip;
                }
            }
            BindPhase::EntrySkip => {
                if self.skip_copy.is_none() {
                    self.skip_copy = Some(SkipCopy::new());
                } else {
                    let entry = self.entry.as_ref().ok_or(GraphRefusal::Identity)?;
                    if self
                        .skip_copy
                        .as_mut()
                        .ok_or(GraphRefusal::Identity)?
                        .advance(entry.name, &entry.object_path, self.skip_reason)
                    {
                        self.skip_primary =
                            Some(self.skip_copy.take().ok_or(GraphRefusal::Identity)?.skip);
                        self.phase = BindPhase::EntrySkipCopy;
                    }
                }
            }
            BindPhase::EntrySkipCopy => {
                if self.skip_copy.is_none() {
                    self.skip_copy = Some(SkipCopy::new());
                } else {
                    // The table keeps the per-entry detail for its
                    // local consumers; the lost stream names the
                    // learned capture input for a run-persistent
                    // learned module, exactly like
                    // `bind_scanned_modules`.
                    let learned = self.module.as_ref().is_some_and(|module| {
                        module.view == crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID
                            && !module.is_read_from_file()
                    });
                    let done = if learned {
                        self.skip_copy
                            .as_mut()
                            .ok_or(GraphRefusal::Identity)?
                            .advance(
                                crate::render::LEARNED_SKIP_SUBJECT,
                                crate::report_reasons::LEARNED_TABLE_UNBOUND_REASON,
                                "",
                            )
                    } else {
                        let skip = self.skip_primary.as_ref().ok_or(GraphRefusal::Identity)?;
                        self.skip_copy
                            .as_mut()
                            .ok_or(GraphRefusal::Identity)?
                            .advance(&skip.subject, &skip.reason, "")
                    };
                    if done {
                        let copy = self.skip_copy.take().ok_or(GraphRefusal::Identity)?.skip;
                        let primary = self.skip_primary.take().ok_or(GraphRefusal::Identity)?;
                        self.module
                            .as_mut()
                            .and_then(|module| module.tables.get_mut(self.table_pos))
                            .ok_or(GraphRefusal::Identity)?
                            .unpinned
                            .push(primary);
                        self.skipped.push(copy);
                        self.phase = BindPhase::DropEntry;
                    }
                }
            }
            BindPhase::DropEntry => {
                drop(self.entry.take());
                self.phase = BindPhase::NextEntry;
            }
            BindPhase::FinishTable => {
                if self
                    .entries
                    .as_ref()
                    .is_some_and(|entries| !entries.as_slice().is_empty())
                {
                    return Err(GraphRefusal::Identity);
                }
                drop(self.entries.take());
                self.entry_objects.push(std::mem::take(&mut self.ids));
                self.forward_verified
                    .push(std::mem::take(&mut self.verified));
                self.table_pos += 1;
                self.phase = BindPhase::TableStart;
            }
            BindPhase::ClaimTables => {
                let module = self.module.as_ref().ok_or(GraphRefusal::Identity)?;
                if !authority.authorizes(module.view) {
                    // A denied (carried) row reconciles without
                    // filing: walk the tables exactly as the filing
                    // arms would, one per credit, so the bounded
                    // per-credit work is unchanged.
                    if self.table_pos < module.tables.len() {
                        self.table_pos += 1;
                    } else {
                        self.phase = BindPhase::ClaimModule;
                    }
                    return Ok(());
                }
                let growth = self
                    .growth
                    .get(&module.view)
                    .ok_or(GraphRefusal::Identity)?;
                match pins.ownership.entry(module.view) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(ViewClaims {
                            tables: Vec::with_capacity(growth.tables),
                            targets: Vec::with_capacity(growth.targets),
                            pins: Vec::with_capacity(growth.pins),
                        });
                    }
                    std::collections::btree_map::Entry::Occupied(mut slot)
                        if self.table_pos < module.tables.len() =>
                    {
                        slot.get_mut()
                            .tables
                            .push(self.object.ok_or(GraphRefusal::Identity)?);
                        self.table_pos += 1;
                    }
                    std::collections::btree_map::Entry::Occupied(_) => {
                        self.phase = BindPhase::ClaimModule;
                    }
                }
            }
            BindPhase::ClaimModule => {
                let view = self.module.as_ref().ok_or(GraphRefusal::Identity)?.view;
                // A denied row files nothing (its ownership entry was
                // never created); traversal still advances below.
                if authority.authorizes(view) {
                    pins.ownership
                        .get_mut(&view)
                        .ok_or(GraphRefusal::Identity)?
                        .pins
                        .push(self.object.ok_or(GraphRefusal::Identity)?);
                }
                self.table_pos = 0;
                self.item_pos = 0;
                self.phase = BindPhase::ClaimEntries;
            }
            BindPhase::ClaimEntries => {
                let module = self.module.as_ref().ok_or(GraphRefusal::Identity)?;
                if let Some(table) = module.tables.get(self.table_pos) {
                    if let Some(entry) = table.entries.get(self.item_pos) {
                        let id = *self
                            .entry_objects
                            .get(self.table_pos)
                            .and_then(|ids| ids.get(self.item_pos))
                            .ok_or(GraphRefusal::Identity)?;
                        // A denied row files nothing; traversal still
                        // advances below.
                        if authority.authorizes(module.view) {
                            let claims = pins
                                .ownership
                                .get_mut(&module.view)
                                .ok_or(GraphRefusal::Identity)?;
                            claims.targets.push((id, entry.file_offset));
                            claims.pins.push(id);
                        }
                        self.item_pos += 1;
                    } else {
                        self.table_pos += 1;
                        self.item_pos = 0;
                    }
                } else {
                    self.phase = BindPhase::FinishModule;
                }
            }
            BindPhase::FinishModule => {
                let object = self.object.take().ok_or(GraphRefusal::Identity)?;
                let pinned_entry = pins.by_id.get(&object).ok_or(GraphRefusal::SourceChanged)?;
                let exports = pinned_entry.exports.clone();
                let getter_present = pinned_entry.getter_present;
                let witness_fault = pinned_entry.witness_fault;
                self.modules.push(ReconciledModule {
                    scanned: self.module.take().ok_or(GraphRefusal::Identity)?,
                    object,
                    entry_objects: std::mem::take(&mut self.entry_objects),
                    forward_verified: std::mem::take(&mut self.forward_verified),
                    exports,
                    getter_present,
                    witness_fault,
                });
                self.phase = BindPhase::NextModule;
            }
            _ => return Err(GraphRefusal::Identity),
        }
        Ok(())
    }
}
