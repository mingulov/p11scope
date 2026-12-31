//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;

impl PinnedObjects {
    /// Clears plan-derived table/target claims before the canonical raw module
    /// set is rebound. Opened pin ownership remains intact.
    pub(crate) fn reset_derived_claims(&mut self) {
        self.bump_copy_version();
        for claims in self.ownership.values_mut() {
            claims.tables.clear();
            claims.targets.clear();
        }
    }

    /// Restores the scan-owned pin layer before Inventory rebinds every retained
    /// module. Rebinding appends independent module/entry pin references; keeping
    /// the previous binding's pins would charge untouched owners repeatedly.
    /// Each retained raw alias keeps its own pin reference, even when several
    /// aliases resolve to the same physical object. Object IDs, aliases, and
    /// opened-file custody remain unchanged.
    pub(crate) fn reset_scan_pin_claims(&mut self) {
        self.bump_copy_version();
        for (view, claims) in &mut self.ownership {
            claims.pins = self
                .raw_ownership
                .get(view)
                .into_iter()
                .flatten()
                .filter_map(|raw| self.raw_to_id.get(raw).copied())
                .filter(|id| self.by_id.contains_key(id))
                .collect();
        }
    }

    /// Scrubs carried function-entry proofs for dropped IDs. Every site
    /// that drops an ID calls this with the same IDs it scrubs claims
    /// for: a proof names its target by capture-local ID, so a dropped
    /// ID's pairs must never survive to match a later bind. Scrubbing
    /// is fail-closed (the entry re-proves fresh); every caller below
    /// already bumps the revision for the membership change.
    pub(super) fn scrub_proven_targets(&mut self, ids: impl IntoIterator<Item = PinnedObjectId>) {
        let ids: BTreeSet<PinnedObjectId> = ids.into_iter().collect();
        if !ids.is_empty() {
            self.proven_targets.retain(|(id, _)| !ids.contains(id));
        }
    }

    pub(crate) fn rejects(&self, key: ObjectKey) -> bool {
        self.rejected_keys.contains(&key)
    }

    /// Whether a same-file generation rotation superseded the
    /// retained pin under `key` (the kept object's pin re-proved in
    /// place under the same id): the key stays routable, unlike a
    /// rejection.
    pub(crate) fn supersedes(&self, key: ObjectKey) -> bool {
        self.superseded_keys.contains(&key)
    }

    /// Whether `key` carries an unresolved physical-identity ambiguity
    /// (equal mapping keys, unequal or unproven opened-file identities).
    /// Like rejection and rotation this latches for the capture, so a
    /// capture-end read covers the whole omission window.
    pub(crate) fn key_is_ambiguous(&self, key: ObjectKey) -> bool {
        self.ambiguous_keys.contains(&key)
    }

    /// Keys this set superseded that `committed` has not: the
    /// per-candidate signal the bind head harvests, mirroring
    /// [`PinnedObjects::newly_rejected_keys`].
    pub(crate) fn newly_superseded_keys(&self, committed: &Self) -> BTreeSet<ObjectKey> {
        self.superseded_keys
            .difference(&committed.superseded_keys)
            .copied()
            .collect()
    }

    /// The raw maps keys that name exactly one opened object, for C1b sweep
    /// matching: a key qualifies only when it is not rejected, every scan
    /// alias filed under it resolves to one capture-local ID, that ID carries
    /// a digest and files no alias under a key that is not a proven name of
    /// its file. A library on an overlay and its copy after a change share the
    /// key: it then names the copy, and [`Self::file_below`] the other one.
    /// Manifest aliases are ignored (they never come from maps).
    pub(crate) fn sweep_match_keys(&self) -> BTreeMap<ObjectKey, PinnedObjectId> {
        let mut ids_by_key: BTreeMap<ObjectKey, BTreeSet<PinnedObjectId>> = BTreeMap::new();
        let mut keys_by_id: BTreeMap<PinnedObjectId, BTreeSet<ObjectKey>> = BTreeMap::new();
        for (raw, id) in &self.raw_to_id {
            if raw.mount_namespace.is_none() {
                continue;
            }
            ids_by_key.entry(raw.key).or_default().insert(*id);
            keys_by_id.entry(*id).or_default().insert(raw.key);
        }
        ids_by_key
            .into_iter()
            .filter_map(|(key, ids)| {
                let (below, ids): (Vec<_>, Vec<_>) = (ids.into_iter())
                    .partition(|id| self.by_id.get(id).is_some_and(|entry| entry.pre_copy_up));
                let id = match (&*ids, &*below) {
                    ([id], [] | [_]) | ([], [id]) => *id,
                    _ => return None,
                };
                if self.rejected_keys.contains(&key) {
                    return None;
                }
                let entry = self.by_id.get(&id)?;
                let named = keys_by_id
                    .get(&id)
                    .is_some_and(|keys| entry.is_named_by(keys));
                (named && !entry.sha256.is_empty()).then_some((key, id))
            })
            .collect()
    }

    /// The file of which `id` is a copy, made when the library was changed on
    /// its overlay. Programs that loaded it before still map this one, and the
    /// memory maps show both under one key.
    pub(crate) fn file_below(&self, id: PinnedObjectId) -> Option<PinnedObjectId> {
        let copy = self.by_id.get(&id).filter(|entry| !entry.pre_copy_up)?;
        let mut below = (self.by_id.iter()).filter(|(_, entry)| {
            entry.pre_copy_up && entry.raw.key == copy.raw.key && !entry.sha256.is_empty()
        });
        let (id, _) = below.next()?;
        below.next().is_none().then_some(*id)
    }

    /// Per-object `(ino, size, ctime)` recheck for C1b's confirmation step:
    /// `Ok(true)` while this one object still matches its pin. Unlike
    /// `check_unchanged` it neither latches nor answers for the whole set,
    /// so one changed object drops only its own sweep attributions.
    pub(crate) fn object_unchanged(&self, id: PinnedObjectId) -> Result<bool, String> {
        let entry = self
            .by_id
            .get(&id)
            .ok_or_else(|| format!("object {id:?} was not pinned"))?;
        entry
            .ask()
            .map(|answer| answer == FileAnswer::Proven)
            .map_err(|error| format!("{}: {error}", entry.path))
    }

    /// Whether nobody saw other bytes in the object: hooks that are in it stay.
    /// For new hooks [`Self::object_unchanged`] is the question.
    pub(crate) fn keeps_its_hooks(&self, id: PinnedObjectId) -> bool {
        self.by_id
            .get(&id)
            .is_some_and(|entry| !hooks_leave(entry.answer_for_hooks(STEP_TIME), Hooks::Count))
    }

    /// `Some(filesystem)` when the pinned object lives on a filesystem whose
    /// inode numbers are not unique per device (FUSE, network filesystems,
    /// tmpfs mounted `inode32` or whose mount cannot be resolved): there a
    /// maps `(device, inode)` cannot name one file, so C1b refuses sweep
    /// matching for it. `Err` only when `fstatfs` itself fails.
    pub(crate) fn nonunique_inode_filesystem(
        &self,
        id: PinnedObjectId,
    ) -> Result<Option<&'static str>, String> {
        let entry = self
            .by_id
            .get(&id)
            .ok_or_else(|| format!("object {id:?} was not pinned"))?;
        repeating_inode_numbers(entry.standing_file().as_raw_fd())
    }

    /// Scrubs one unproven raw observation and every entry left without a
    /// filed raw. Refusal provenance lives in `refused_keys`; the object
    /// itself stays fail-closed absent unless another alias still proves it.
    /// Scrubs one view's failed observation of `raw`: drops the view's
    /// own possibly-partial filing, and the raw itself only when no other
    /// view's custody shares it. A refusal fails its own observation; a
    /// proven peer that filed the same raw keeps its pin.
    ///
    /// Only a peer's FRESH custody shares the raw: carried rows are carry
    /// evidence of a superseded generation, never proof, so they cannot
    /// keep a refused raw alive. In the shared arm the refuser's own claim
    /// on the raw's object ends too, unless another of the refuser's rows
    /// still proves that object: a stale claim would otherwise hold the
    /// id through later purges after the peer retires.
    pub(super) fn scrub_observation(&mut self, view: ProcessViewId, raw: &RawObjectInstance) {
        let shared = self
            .raw_ownership
            .iter()
            .any(|(owner, custody)| *owner != view && custody.is_fresh() && custody.contains(raw));
        if !shared {
            self.scrub_raw(raw);
            return;
        }
        if !self
            .raw_ownership
            .get_mut(&view)
            .is_some_and(|custody| custody.remove(raw))
        {
            return;
        }
        self.bump_revision();
        let Some(id) = self.raw_to_id.get(raw).copied() else {
            return;
        };
        let still_proven = self.raw_ownership.get(&view).is_some_and(|custody| {
            custody
                .iter()
                .any(|other| self.raw_to_id.get(other) == Some(&id))
        });
        if still_proven {
            return;
        }
        if let Some(claims) = self.ownership.get_mut(&view) {
            claims.remove(&BTreeSet::from([id]));
            if claims.tables.is_empty() && claims.targets.is_empty() && claims.pins.is_empty() {
                self.ownership.remove(&view);
            }
        }
    }

    pub(crate) fn scrub_raw(&mut self, raw: &RawObjectInstance) {
        if self.raw_to_id.remove(raw).is_none() {
            return;
        }
        self.bump_revision();
        let live: BTreeSet<PinnedObjectId> = self.raw_to_id.values().copied().collect();
        let dropped: BTreeSet<PinnedObjectId> = self
            .by_id
            .keys()
            .copied()
            .filter(|id| !live.contains(id))
            .collect();
        if dropped.is_empty() {
            return;
        }
        self.scrub_proven_targets(dropped.iter().copied());
        self.by_id.retain(|id, _| !dropped.contains(id));
        for claims in self.ownership.values_mut() {
            claims.remove(&dropped);
        }
        self.ownership.retain(|_, claims| {
            !(claims.tables.is_empty() && claims.targets.is_empty() && claims.pins.is_empty())
        });
        for raws in self.raw_ownership.values_mut() {
            raws.retain(|raw| self.raw_to_id.contains_key(raw));
        }
    }

    /// The held object's `vm_file` identity ([`self_mapped_file`]):
    /// what another process's `map_files` range must equal before a maps
    /// key may stand for this object there (C1b sweep matching).
    pub(crate) fn object_mapped_identity(&self, id: PinnedObjectId) -> Result<MappedFile, String> {
        let entry = self
            .by_id
            .get(&id)
            .ok_or_else(|| format!("object {id:?} was not pinned"))?;
        match entry.reusable_mapped_file() {
            Some(mapped) => Ok(mapped),
            None => self_mapped_file(&entry.standing_file()),
        }
    }

    /// [`Self::object_mapped_identity`] as proven when the object was
    /// pinned, or `None`. Never maps the file, so it is safe on a file a
    /// capture watches.
    pub(crate) fn pinned_mapped_identity(&self, id: PinnedObjectId) -> Option<MappedFile> {
        self.by_id.get(&id)?.reusable_mapped_file()
    }

    /// The file of an object that maps show with a key of an overlay, and its
    /// identity as a program shows it. That identity proves nothing on an
    /// overlay: a program that kept the old file after a change shows it too.
    /// Only the kernel's proof about the file counts.
    pub(crate) fn overlay_file(
        &self,
        id: PinnedObjectId,
    ) -> Option<(Arc<std::fs::File>, MappedFile)> {
        let entry = self.by_id.get(&id)?;
        let name = entry.standing();
        if entry.pre_copy_up {
            return Some((name.file.arc().clone(), entry.reusable_mapped_file()?));
        }
        if !entry.overlay {
            return None;
        }
        // The identity of the returned file, birth included: it is held,
        // so it is the pinned one.
        let identity = scopekit_identity::file::reading::read_open_file(&name.file.arc())
            .ok()?
            .identity();
        let held = MappedFile {
            identity,
            fs_magic: Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
        };
        Some((name.file.arc().clone(), held))
    }

    /// The keys under which maps show the file, by any of its names.
    pub(crate) fn maps_keys(&self, id: PinnedObjectId) -> Vec<ObjectKey> {
        let Some(entry) = self.by_id.get(&id) else {
            return Vec::new();
        };
        let mut keys = entry.names.maps_keys();
        keys.push(entry.raw.key);
        keys
    }

    /// Every pinned object, for `discovery[]`.
    pub fn pinned(&self) -> impl Iterator<Item = PinnedSummary<'_>> {
        self.by_id
            .iter()
            .map(|(id, entry)| Self::summary_of(*id, entry))
    }

    /// Canonical, finite source ownership for one opened capture-local object.
    /// Raw aliases remain private; output only needs to distinguish scan,
    /// optional-manifest and optional-prearm authority, in that order.
    pub fn sources(&self, id: PinnedObjectId) -> Vec<&'static str> {
        let mut scan = false;
        let mut manifest = false;
        let mut prearm = false;
        for (raw, observed) in &self.raw_to_id {
            if *observed != id {
                continue;
            }
            let from_file =
                raw.mount_namespace == Some(crate::discovery::scan::ScannedModule::READ_FROM_FILE);
            if raw.mount_namespace.is_some() && !from_file {
                scan = true;
            } else if raw.prearm || from_file {
                prearm = true;
            } else {
                manifest = true;
            }
        }
        [
            scan.then_some("scan"),
            manifest.then_some("manifest"),
            prearm.then_some("prearm"),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    pub fn view_claims(&self, view: ProcessViewId) -> Option<&ViewClaims> {
        self.ownership.get(&view)
    }

    /// Views whose raw ownership still names `key`. Pin loss keeps the
    /// raw view link (the pin is gone but the viewing process is not),
    /// while view retirement drops it with the view — so this tells a
    /// live view's unattributed rows from a dead view's retirement.
    pub fn raw_owner_views(&self, key: &ObjectKey) -> Vec<ProcessViewId> {
        self.raw_ownership
            .iter()
            .filter(|(_, raws)| raws.iter().any(|raw| raw.key == *key))
            .map(|(view, _)| *view)
            .collect()
    }

    /// Clears one released view's scan-only provenance: custody rows and
    /// refusal marks name process generations, so numeric view-ID reuse
    /// must never inherit them. Committed object custody is unchanged.
    /// Ends one retiring view's custody generation (the single custody
    /// retirement site): rows whose pin is in `keep` stay under the view as
    /// [`CustodyGeneration::Carried`] by `proof`; the other rows are taken
    /// out and returned for the caller's routing purge. The post-purge
    /// pruning drops every carried row whose object did not survive, and
    /// `release_view_id` clears the rest before the numeric ID is reused.
    ///
    /// Returns the removed rows and whether the kept rows changed their
    /// generation tag: the tag is content, so a retag alone (a claimless
    /// view whose every row is kept) must still move the revision.
    pub(super) fn retire_view_custody(
        &mut self,
        view: ProcessViewId,
        keep: &BTreeSet<PinnedObjectId>,
        proof: RetirementProof,
    ) -> (BTreeSet<RawObjectInstance>, bool) {
        let Some(mut custody) = self.raw_ownership.remove(&view) else {
            return (BTreeSet::new(), false);
        };
        let removed: BTreeSet<RawObjectInstance> = custody
            .iter()
            .filter(|raw| !self.raw_to_id.get(raw).is_some_and(|id| keep.contains(id)))
            .cloned()
            .collect();
        custody.retain(|raw| !removed.contains(raw));
        let mut retagged = false;
        if !custody.is_empty() {
            let before = custody.generation();
            custody.carry(CarryCause::Retired(proof));
            retagged = custody.generation() != before;
            self.raw_ownership.insert(view, custody);
        }
        (removed, retagged)
    }

    pub(crate) fn clear_view_scan_records(&mut self, view: ProcessViewId) {
        let had_raws = self.raw_ownership.remove(&view).is_some();
        let refused_before = self.refused_keys.len();
        self.refused_keys
            .retain(|(refused_view, _)| *refused_view != view);
        if had_raws || self.refused_keys.len() != refused_before {
            self.bump_revision();
        }
    }

    /// Ids that stay resolvable without ownership claims anywhere: the
    /// except-carry shape. Global purges spare them (one view's replace
    /// or prune must not drop another view's carried coverage); fully
    /// dropped ids stay dropped.
    pub(crate) fn carried_ids(&self) -> BTreeSet<PinnedObjectId> {
        let claimed: BTreeSet<PinnedObjectId> = self
            .ownership
            .values()
            .flat_map(|claims| {
                claims
                    .tables
                    .iter()
                    .chain(claims.targets.iter().map(|(id, _)| id))
                    .chain(&claims.pins)
            })
            .copied()
            .collect();
        self.by_id
            .keys()
            .copied()
            .filter(|id| !claimed.contains(id))
            .collect()
    }

    /// Whole-store ownership equality: every view's claims and raw
    /// mappings identical. The inventory fast path uses this (with pin
    /// identity) to decide whether its candidate moved anything at all.
    pub(crate) fn ownership_matches(&self, other: &Self) -> bool {
        self.ownership == other.ownership && self.raw_ownership == other.raw_ownership
    }

    /// Retires one accepted process generation without disturbing another view or a
    /// manifest that still owns the same opened object. Returns the exact claims that
    /// were removed so the caller can rebuild its plan from the remaining modules.
    ///
    /// Retirement requires proof: callers retire through
    /// [`retire_view_only_if_proven_gone`](Self::retire_view_only_if_proven_gone),
    /// never this raw custody op.
    pub(super) fn remove_view_except(
        &mut self,
        view: ProcessViewId,
        keep: &BTreeSet<PinnedObjectId>,
        proof: RetirementProof,
    ) -> Option<ViewClaims> {
        // Refusal marks belong to one process generation: prune the
        // retiring view's marks first, even when it owns nothing (a
        // view that only refused), so a reused numeric ID never
        // contradicts its successor's filings.
        let refused_before = self.refused_keys.len();
        self.refused_keys.retain(|(retired, _)| *retired != view);
        let pruned_refused = self.refused_keys.len() != refused_before;
        // The generation's scan custody ends here, claims or not: rows
        // proving a carried pin stay as typed carry evidence (never
        // fresh proof, never a fence); every other row retires with the
        // view. A claimless view (synthetic or replace-preserved custody)
        // gets the same treatment as one with claims.
        let (removed_raws, retagged) = self.retire_view_custody(view, keep, proof);
        let Some(removed) = self.ownership.remove(&view) else {
            if pruned_refused || retagged || !removed_raws.is_empty() {
                self.bump_revision();
            }
            return None;
        };
        self.bump_revision();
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
        let candidates: BTreeSet<_> = removed
            .tables
            .iter()
            .chain(removed.targets.iter().map(|(id, _)| id))
            .chain(&removed.pins)
            .copied()
            .collect();
        let retained: BTreeSet<_> = self
            .ownership
            .values()
            .flat_map(|claims| {
                claims
                    .tables
                    .iter()
                    .chain(claims.targets.iter().map(|(id, _)| id))
                    .chain(&claims.pins)
            })
            .copied()
            .chain(
                self.raw_to_id
                    .iter()
                    .filter_map(|(raw, id)| raw.mount_namespace.is_none().then_some(*id)),
            )
            .collect();
        let unowned: BTreeSet<_> = candidates
            .difference(&retained)
            .copied()
            .filter(|id| !keep.contains(id))
            .collect();
        self.scrub_proven_targets(unowned.iter().copied());
        self.by_id.retain(|id, _| !unowned.contains(id));
        self.raw_to_id.retain(|raw, id| {
            !unowned.contains(id)
                && (!removed_raws.contains(raw) || retained_raws.contains(raw) || keep.contains(id))
        });
        // Scan records must not outlive their routing: drop every raw
        // no longer in raw_to_id from every record set. Ownerless
        // non-empty sets from replace-without-claims carry live resolve
        // rows and stay; empty ownerless sets drop.
        for raws in self.raw_ownership.values_mut() {
            raws.retain(|raw| self.raw_to_id.contains_key(raw));
        }
        let ownership = &self.ownership;
        self.raw_ownership
            .retain(|owner, raws| !raws.is_empty() || ownership.contains_key(owner));
        Some(removed)
    }

    /// The only way to retire one view's committed pins: the caller
    /// names the proof (admission owner 3) that this generation is
    /// gone. A failed rescan is not a proof — it keeps the pins with
    /// a named gap at the call site instead of calling here.
    pub fn retire_view_only_if_proven_gone(
        &mut self,
        view: ProcessViewId,
        proof: RetirementProof,
    ) -> Option<ViewClaims> {
        self.retire_view_except_proven(view, proof, &BTreeSet::new())
    }

    /// [`retire_view_only_if_proven_gone`](Self::retire_view_only_if_proven_gone),
    /// except ids in `keep` survive the by-id/raw purge as claimless carried
    /// pins. `IdentityChanged` never carries: the proof itself says the old
    /// generation's pins were superseded. That arm is unreachable from the
    /// four keep sites (their proofs come from `classify_retirement`,
    /// which never returns it); only direct producers name it.
    pub fn retire_view_except_proven(
        &mut self,
        view: ProcessViewId,
        proof: RetirementProof,
        keep: &BTreeSet<PinnedObjectId>,
    ) -> Option<ViewClaims> {
        let no_carry = BTreeSet::new();
        let keep = match proof {
            RetirementProof::IdentityChanged => &no_carry,
            RetirementProof::Exited | RetirementProof::OperatorRemoval => keep,
        };
        self.remove_view_except(view, keep, proof)
    }

    /// Pure scratch filter for tests: a clone without one view's pins.
    #[cfg(test)]
    pub fn without_view(mut self, view: ProcessViewId) -> Self {
        // An empty keep carries nothing, so the proof names no row.
        self.remove_view_except(view, &BTreeSet::new(), RetirementProof::OperatorRemoval);
        self
    }

    /// Whether the files that stay when the views in `without` leave are still
    /// the pinned ones. No change is recorded: this only asks.
    pub(crate) fn unchanged_without(&self, without: &BTreeSet<ProcessViewId>) -> bool {
        self.all_staying(without, |entry| entry.ask() == Ok(FileAnswer::Proven))
    }

    /// Whether the hooks may stay in all these files.
    pub(crate) fn keep_their_hooks_without(&self, without: &BTreeSet<ProcessViewId>) -> bool {
        self.all_staying(without, |entry| {
            !hooks_leave(entry.answer_for_hooks(STEP_TIME), Hooks::Count)
        })
    }

    /// Whether `holds` for every file that stays when the views in `without`
    /// leave. A file leaves with them when only they claim it and no global raw
    /// names it. One walk over the claims, no copy of the store.
    fn all_staying(
        &self,
        without: &BTreeSet<ProcessViewId>,
        holds: impl Fn(&Entry) -> bool,
    ) -> bool {
        let mut leaving = BTreeSet::new();
        let mut staying = BTreeSet::new();
        for (owner, claims) in &self.ownership {
            let side = if without.contains(owner) {
                &mut leaving
            } else {
                &mut staying
            };
            // A provider's functions follow each other: file each run once.
            let mut last = None;
            for id in claims
                .tables
                .iter()
                .chain(claims.targets.iter().map(|(id, _)| id))
                .chain(&claims.pins)
            {
                if last != Some(id) {
                    side.insert(*id);
                    last = Some(id);
                }
            }
        }
        for (raw, id) in &self.raw_to_id {
            if raw.mount_namespace.is_none() {
                staying.insert(*id);
            }
        }
        self.by_id
            .iter()
            .filter(|(id, _)| staying.contains(id) || !leaving.contains(id))
            .all(|(_id, entry)| {
                #[cfg(test)]
                if super::pin_check_fault_test::take(*_id).is_some() {
                    return false;
                }
                holds(entry)
            })
    }

    /// Every object a raw alias still names: a view-owned raw mapping
    /// to it, or a global (mount-namespace-less) raw mapping to it.
    /// Carrier-pin reclaim keeps aliased ids even when claimless and
    /// rowless (run-learned tables and global observations alias here).
    /// Prebuilt once per reclaim pass: per-id alias scans would repeat
    /// the raw walk per candidate.
    pub(crate) fn raw_aliased_ids(&self) -> BTreeSet<PinnedObjectId> {
        let owned: BTreeSet<&RawObjectInstance> = self.raw_ownership.values().flatten().collect();
        self.raw_to_id
            .iter()
            .filter(|(raw, _)| raw.mount_namespace.is_none() || owned.contains(*raw))
            .map(|(_, id)| *id)
            .collect()
    }
}
