//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

impl PinnedObjects {
    pub(crate) fn newly_rejected_keys(&self, committed: &Self) -> BTreeSet<ObjectKey> {
        self.rejected_keys
            .difference(&committed.rejected_keys)
            .copied()
            .collect()
    }

    /// Re-applies rejected keys onto a conservative planning scratch.
    /// Records unproven rejections (never marked proven): it feeds
    /// planning scratches only, never an absorbed fresh side, so no
    /// proven collision can slip the absorb guard through it, and
    /// routing stays refused either way.
    pub(crate) fn reapply_rejected_keys(&mut self, keys: &BTreeSet<ObjectKey>) -> Vec<Skipped> {
        for key in keys {
            // Same routing as before: a repeated re-application files
            // the finite collision-group ambiguity, once per raw key.
            let repeated = self.rejected_keys.contains(key);
            self.reject_key(*key);
            if repeated {
                self.ambiguous_keys.insert(*key);
            }
        }
        let mut skipped = Vec::new();
        self.publish_ambiguities(&mut skipped);
        skipped
    }

    /// Builds disposable capture-local identity state from pristine per-view pins.
    /// Cloning shares the already-opened files through `Arc`; it neither reopens nor
    /// duplicates an fd, and destructive collision handling cannot alter a source.
    pub fn aggregate_views<'a>(views: impl IntoIterator<Item = &'a Self>) -> (Self, Vec<Skipped>) {
        let mut aggregate = Self::empty();
        let mut skipped = Vec::new();
        for view in views {
            skipped.extend(aggregate.absorb(view.clone()));
        }
        (aggregate, skipped)
    }

    /// The path Aya reopens for this object: an fd this capture holds, never a name
    /// resolved again through a namespace that may not mean the same file.
    pub fn attach_path_for(&self, id: PinnedObjectId) -> Result<PathBuf, String> {
        self.by_id
            .get(&id)
            .map(|entry| HookFile::of(entry).path())
            .ok_or_else(|| format!("object {id:?} was not pinned"))
    }

    /// The file to set a hook on this object through, and to check afterwards.
    pub(crate) fn hook_file(&self, id: PinnedObjectId) -> Result<HookFile, String> {
        let entry = self.by_id.get(&id);
        entry
            .map(HookFile::of)
            .ok_or_else(|| format!("object {id:?} was not pinned"))
    }

    /// The already-opened object behind a canonical capture-local ID.
    /// Live discovery uses this for ELF facts without reopening a pathname or
    /// recomputing the pin's identity digest.
    pub(crate) fn file_for(&self, id: PinnedObjectId) -> Option<Arc<std::fs::File>> {
        let entry = self.by_id.get(&id)?;
        Some(entry.standing_file().arc().clone())
    }

    /// The pin's held `(ino, size, ctime)` baseline: the condition-4
    /// join domain for the pre-arm witness's open-time pin.
    pub(crate) fn pin_for(&self, id: PinnedObjectId) -> Option<Pin> {
        self.by_id
            .get(&id)
            .map(|entry| entry.standing().proof.accepted())
    }

    /// Every maps-visible key this capture-local object is retained under
    /// (scan aliases included), sorted and deduplicated. Task 3 Stage A
    /// selects the object's ranges in `/proc/PID/maps` by these.
    pub(crate) fn raw_keys_for(&self, id: PinnedObjectId) -> Vec<ObjectKey> {
        let mut keys = self.raw_to_id.keys_of(id).to_vec();
        if let Some(entry) = self.by_id.get(&id)
            && let Err(at) = keys.binary_search(&entry.raw.key)
        {
            keys.insert(at, entry.raw.key);
        }
        keys
    }

    /// Whether a physical `(dev_major, dev_minor, ino)` names this pinned
    /// object: one of its raw keys, or — on a pre-6.8 overlay split — the
    /// kernel maps rendering the pin-time probe proved for its exact held
    /// fd. The single join predicate behind the provider proof and its
    /// mirrors, so a split-proved binding resolves identically at
    /// admission, labeling, and selection.
    ///
    /// A selector, not file identity: the maps key is not unique (inode
    /// numbers repeat across btrfs subvolumes and overlay layers), so a
    /// different file with the same bytes can pass this match. The binding
    /// authority is the H0 receipt, which keeps only ranges whose
    /// `map_files` identity matches the observer's own self-mapping of
    /// the held fd and refuses on zero kept ranges.
    pub(crate) fn object_matches_key(
        &self,
        object: PinnedObjectId,
        dev_major: u64,
        dev_minor: u64,
        ino: u64,
    ) -> bool {
        let hit = |key: &ObjectKey| {
            key.device.major == dev_major && key.device.minor == dev_minor && key.inode == ino
        };
        self.raw_to_id.keys_of(object).iter().any(hit)
            || self.by_id.get(&object).is_some_and(|entry| {
                hit(&entry.raw.key) || entry.probed_maps_key.as_ref().is_some_and(hit)
            })
    }

    /// Lets the kernel's maps show `object` under another device and inode.
    #[cfg(test)]
    pub(crate) fn show_in_maps_for_test(
        &mut self,
        object: PinnedObjectId,
        major: u64,
        minor: u64,
        inode: u64,
    ) {
        let entry = self.by_id.get_mut(&object).expect("a pinned object");
        entry.probed_maps_key = Some(ObjectKey {
            device: Device { major, minor },
            inode,
        });
    }

    pub(crate) fn abi_for(&self, id: PinnedObjectId) -> Option<ElfAbi> {
        self.by_id.get(&id).map(|entry| entry.abi)
    }

    /// The pinned object's standard-name `.dynsym` definitions; empty when
    /// the object is not pinned here.
    pub(crate) fn exports_for(&self, id: PinnedObjectId) -> Arc<[(String, u64)]> {
        self.by_id
            .get(&id)
            .map_or_else(|| Arc::from(Vec::new()), |entry| entry.exports.clone())
    }

    /// The pinned object's proven function-entry file offsets, sorted;
    /// empty when the object is not pinned here or carries no proof.
    pub(crate) fn function_starts_for(&self, id: PinnedObjectId) -> Arc<[u64]> {
        self.by_id.get(&id).map_or_else(
            || Arc::from(Vec::new()),
            |entry| entry.function_starts.clone(),
        )
    }

    /// Whether the pinned object is a program, not a library that can also be
    /// started (see [`scopekit_elf::is_program_file`]).
    pub(crate) fn is_program(&self, id: PinnedObjectId) -> bool {
        self.file_for(id)
            .is_some_and(|file| scopekit_elf::is_program_file(&file).unwrap_or(false))
    }

    /// The witness-completeness bits for the pinned object's exports:
    /// `(getter_present, witness_fault)`. False when the object is not
    /// pinned here (whose empty exports can never prove anyway).
    pub(crate) fn export_witness_flags_for(&self, id: PinnedObjectId) -> (bool, bool) {
        self.by_id.get(&id).map_or((false, false), |entry| {
            (entry.getter_present, entry.witness_fault)
        })
    }

    /// The content lookup key of a pinned object; `None` when it is not
    /// pinned here or carries no digest (never comparable).
    pub(crate) fn content_key(&self, id: PinnedObjectId) -> Option<PinnedContentKey> {
        let entry = self.by_id.get(&id)?;
        #[cfg(test)]
        if let Some(key) = super::snapshot_test::key_of(id) {
            return Some(key);
        }
        (!entry.sha256.is_empty()).then(|| PinnedContentKey::of(entry))
    }

    /// Custody of one pinned object, judged on that object's pin as it is
    /// now (the held-fd check below), never on the set's sticky history: a
    /// re-proved rotation retains, a stale pin refuses.
    pub(crate) fn retain_inventory_target(
        &self,
        id: PinnedObjectId,
    ) -> Result<RetainedInventoryTarget, String> {
        let entry = self
            .by_id
            .get(&id)
            .ok_or_else(|| format!("Inventory object {id:?} was not pinned"))?
            .clone();
        let retained = RetainedInventoryTarget::of(entry);
        match retained.file_answer_soon()? {
            FileAnswer::Proven => Ok(retained),
            FileAnswer::Reading => Err(format!("Inventory object {id:?} is being read again")),
            FileAnswer::Changed => Err(format!("Inventory object {id:?} changed before retention")),
            FileAnswer::Unreadable => {
                Err(format!("Inventory object {id:?} could not be read again"))
            }
        }
    }

    /// Read-only bound before the first retained-target clone. The same
    /// field/capacity arithmetic also charges later `share` copies; identity
    /// checks and retention remain the responsibility of their existing path.
    pub(crate) fn retained_target_copy_allocation_charge(
        &self,
        id: PinnedObjectId,
    ) -> Option<usize> {
        retained_entry_copy_allocation_charge(self.by_id.get(&id)?)
    }

    /// Replaces the raw ownership for one retained process generation while
    /// keeping exact canonical entries available for ID reuse. The incoming
    /// pin set was built through the same `ProcessView`; unequal full identity
    /// for an equal raw key therefore follows the ordinary collision path.
    /// Retirement requires proof: callers replace through
    /// [`replace_view_pins_proven`](Self::replace_view_pins_proven),
    /// never this raw custody op.
    pub(super) fn replace_view_pins(
        &mut self,
        view: ProcessViewId,
        incoming: PinnedObjects,
        preserve: &[PinnedObjectId],
    ) -> Vec<Skipped> {
        self.replace_view_pins_inner(view, incoming, preserve, preserve)
    }

    /// [`replace_view_pins`](Self::replace_view_pins) with split sets:
    /// `preserve` ids stay resolvable, but only `claims_for` restore
    /// ownership claims. The loader id of a view keeps its claims while
    /// committed provider ids stay merely resolvable: carried coverage must
    /// not re-own the rescanned view.
    pub(crate) fn replace_view_pins_with_claims_for(
        &mut self,
        view: ProcessViewId,
        incoming: PinnedObjects,
        preserve: &[PinnedObjectId],
        claims_for: &[PinnedObjectId],
    ) -> Vec<Skipped> {
        self.replace_view_pins_inner(view, incoming, preserve, claims_for)
    }

    pub(super) fn replace_view_pins_inner(
        &mut self,
        view: ProcessViewId,
        incoming: PinnedObjects,
        preserve_resolve: &[PinnedObjectId],
        preserve_claims: &[PinnedObjectId],
    ) -> Vec<Skipped> {
        self.bump_revision();
        // Carried coverage first: the remove below would make this view's
        // own ids look carried.
        let carried = self.carried_ids();
        self.ownership.remove(&view);
        let resolve: BTreeSet<_> = preserve_resolve.iter().copied().collect();
        let claim_ids: BTreeSet<_> = preserve_claims.iter().copied().collect();
        let view_raws = self.raw_ownership.remove(&view).unwrap_or_default();
        // Preserved rows rejoin under the generation that proved them.
        let view_generation = view_raws.generation();
        let resolve_raws: BTreeSet<_> = view_raws
            .iter()
            .filter(|raw| {
                self.raw_to_id
                    .get(raw)
                    .is_some_and(|id| resolve.contains(id))
            })
            .cloned()
            .collect();
        let claim_raws: BTreeSet<_> = view_raws
            .iter()
            .filter(|raw| {
                self.raw_to_id
                    .get(raw)
                    .is_some_and(|id| claim_ids.contains(id))
            })
            .cloned()
            .collect();
        let skipped = self.absorb(incoming);
        let resolve_raws: BTreeSet<_> = resolve_raws
            .into_iter()
            .filter(|raw| {
                self.raw_to_id
                    .get(raw)
                    .is_some_and(|id| resolve.contains(id))
            })
            .collect();
        let claim_raws: BTreeSet<_> = claim_raws
            .into_iter()
            .filter(|raw| {
                self.raw_to_id
                    .get(raw)
                    .is_some_and(|id| claim_ids.contains(id))
            })
            .collect();
        // Preserved ids survive even without raw ownership for the view
        // (their claims were recorded without raw mappings): like
        // `remove_view_except`, preserve means preserve.
        let preserved_present: BTreeSet<_> = resolve
            .iter()
            .filter(|id| self.by_id.contains_key(id))
            .copied()
            .collect();
        // Carried coverage (resolvable, claimless) survives every purge.
        let preserved_present: BTreeSet<_> = preserved_present.union(&carried).copied().collect();
        // Claims restore exactly as before (raw-ownership-gated): only the
        // by-id/raw survival below is broadened, so preserved ids stay
        // resolvable without raw mappings.
        let restore_ownership = !claim_raws.is_empty();
        // Claims imply fresh custody: rows restored beside restored
        // claims rejoin as this generation's proof, so a claimed view
        // never holds carried custody (it would neither fence nor prove).
        let restore_generation = if restore_ownership {
            CustodyGeneration::Fresh
        } else {
            view_generation
        };
        if !resolve_raws.is_empty() {
            self.raw_ownership
                .entry(view)
                .or_default()
                .restore(restore_generation, resolve_raws);
        }
        if restore_ownership {
            self.ownership
                .entry(view)
                .or_default()
                .pins
                .extend(claim_ids.iter().filter(|id| self.by_id.contains_key(id)));
        }

        let retained_raws: BTreeSet<_> = self
            .raw_ownership
            .values()
            .flatten()
            .cloned()
            .chain(
                self.raw_to_id
                    .keys()
                    .filter(|raw| raw.mount_namespace.is_none())
                    .cloned(),
            )
            .collect();
        self.raw_to_id
            .retain(|raw, id| retained_raws.contains(raw) || preserved_present.contains(id));
        let retained_ids: BTreeSet<_> = self.raw_to_id.values().copied().collect();
        let dropped: BTreeSet<_> = self
            .by_id
            .keys()
            .copied()
            .filter(|id| !retained_ids.contains(id) && !preserved_present.contains(id))
            .collect();
        self.by_id
            .retain(|id, _| retained_ids.contains(id) || preserved_present.contains(id));
        // Dropping entries must not strand their claimants: scrub ownership
        // claims and owned raws for the dropped ids, mirroring remove_view.
        // A no-op whenever raw ownership is complete, as production scans
        // always attach it at pin time.
        if !dropped.is_empty() {
            self.scrub_proven_targets(dropped.iter().copied());
            for claims in self.ownership.values_mut() {
                claims.remove(&dropped);
            }
            for raws in self.raw_ownership.values_mut() {
                raws.retain(|raw| self.raw_to_id.contains_key(raw));
            }
        }
        self.debug_assert_claims_imply_fresh_custody();
        skipped
    }

    /// The custody invariant: a view holding ownership claims holds fresh
    /// custody or none. Carried custody belongs to a claimless (retired
    /// or denied) generation only.
    pub(super) fn claimed_views_with_carried_custody(&self) -> Vec<ProcessViewId> {
        self.ownership
            .keys()
            .filter(|view| {
                self.raw_ownership
                    .get(view)
                    .is_some_and(|custody| !custody.is_empty() && !custody.is_fresh())
            })
            .copied()
            .collect()
    }

    pub(super) fn debug_assert_claims_imply_fresh_custody(&self) {
        debug_assert!(
            self.claimed_views_with_carried_custody().is_empty(),
            "claimed views hold carried custody: {:?}",
            self.claimed_views_with_carried_custody()
        );
    }

    /// The only way to supersede one view's pins with a rescan's
    /// incoming pins: the caller names the proof (admission owner 3)
    /// that the previous generation is superseded. A failed rescan is
    /// not a proof — it keeps the committed pins with a named gap at
    /// the call site instead of calling here.
    pub fn replace_view_pins_proven(
        &mut self,
        view: ProcessViewId,
        incoming: PinnedObjects,
        preserve: &[PinnedObjectId],
        proof: RetirementProof,
    ) -> Vec<Skipped> {
        // The proof gates the caller, not this path: the purge carries
        // carried_ids() exactly as dev did (no behavior change).
        let _ = proof;
        self.replace_view_pins(view, incoming, preserve)
    }

    /// Drops one view's scan-owned raws that no surviving module references —
    /// neither as its own file nor as a table-entry dependency — and reclaims
    /// the pins left with no owner, with the same custody as
    /// `replace_view_pins` (`by_id`, `raw_to_id`, per-view claims). Loader,
    /// manifest/pre-arm and other-view ownership is preserved: only scan
    /// raws owned by `view` outside `surviving` (and outside `preserve`)
    /// are removed, and the global prune keeps every raw another view, a
    /// manifest or a pre-arm alias still owns. Kept modules keep their
    /// exact retained identities; only already-retired facts lose pins, so
    /// a later mutation of an unloaded file cannot poison the
    /// capture-wide `check_unchanged`. Retirement requires proof:
    /// callers prune through
    /// [`prune_view_pins_to_modules_proven`](Self::prune_view_pins_to_modules_proven),
    /// never this raw custody op.
    pub(super) fn prune_view_pins_to_modules(
        &mut self,
        view: ProcessViewId,
        surviving: &[ScannedModule],
        preserve: &[PinnedObjectId],
    ) {
        self.bump_revision();
        let carried = self.carried_ids();
        let mut live: BTreeSet<RawObjectInstance> = BTreeSet::new();
        for module in surviving {
            if let Some(own) = RawObjectInstance::scanned(module, module.key, &module.path) {
                live.insert(own);
            }
            for entry in module.tables.iter().flat_map(|table| &table.entries) {
                if let Some(target) =
                    RawObjectInstance::scanned(module, entry.object, &entry.object_path)
                {
                    live.insert(target);
                }
            }
        }
        let preserved: BTreeSet<PinnedObjectId> = preserve.iter().copied().collect();
        let doomed: Vec<RawObjectInstance> = self
            .raw_ownership
            .get(&view)
            .into_iter()
            .flatten()
            .filter(|raw| {
                raw.mount_namespace.is_some()
                    && !live.contains(raw)
                    && !self
                        .raw_to_id
                        .get(raw)
                        .is_some_and(|id| preserved.contains(id))
            })
            .cloned()
            .collect();
        if let Some(owned) = self.raw_ownership.get_mut(&view) {
            for raw in &doomed {
                owned.remove(raw);
            }
        }
        // Preserved ids survive the global purge even with no ownership
        // anywhere (like `replace_view_pins_inner`): preserve means
        // preserve.
        let preserved_present: BTreeSet<_> = preserved
            .iter()
            .filter(|id| self.by_id.contains_key(id))
            .copied()
            .collect();
        // Carried coverage (resolvable, claimless) survives every purge.
        let preserved_present: BTreeSet<_> = preserved_present.union(&carried).copied().collect();
        let retained_raws: BTreeSet<_> = self
            .raw_ownership
            .values()
            .flatten()
            .cloned()
            .chain(
                self.raw_to_id
                    .keys()
                    .filter(|raw| raw.mount_namespace.is_none())
                    .cloned(),
            )
            .collect();
        self.raw_to_id
            .retain(|raw, id| retained_raws.contains(raw) || preserved_present.contains(id));
        let retained_ids: BTreeSet<_> = self.raw_to_id.values().copied().collect();
        let dropped: BTreeSet<_> = self
            .by_id
            .keys()
            .copied()
            .filter(|id| !retained_ids.contains(id) && !preserved_present.contains(id))
            .collect();
        self.by_id
            .retain(|id, _| retained_ids.contains(id) || preserved_present.contains(id));
        // Dropping entries must not strand their claimants: scrub ownership
        // claims and owned raws for the dropped ids, mirroring remove_view.
        if !dropped.is_empty() {
            self.scrub_proven_targets(dropped.iter().copied());
            for claims in self.ownership.values_mut() {
                claims.remove(&dropped);
            }
            for raws in self.raw_ownership.values_mut() {
                raws.retain(|raw| self.raw_to_id.contains_key(raw));
            }
        }
    }

    /// The only way to prune one view's pins to its surviving modules:
    /// the caller names the proof (admission owner 3) that the pruned
    /// generation is gone. A failed rescan is not a proof — it keeps
    /// the committed pins with a named gap at the call site instead of
    /// calling here.
    pub fn prune_view_pins_to_modules_proven(
        &mut self,
        view: ProcessViewId,
        surviving: &[ScannedModule],
        preserve: &[PinnedObjectId],
        proof: RetirementProof,
    ) {
        // The proof gates the caller, not this path: the purge carries
        // carried_ids() exactly as dev did (no behavior change).
        let _ = proof;
        self.prune_view_pins_to_modules(view, surviving, preserve)
    }
}
