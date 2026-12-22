//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

impl PinnedObjects {
    /// Extracts the proof-scoped pins for one owned-learn proof:
    /// its own file entry (by `object`, resolved in this same
    /// store) plus its table-entry dependency entries (by content
    /// through `module`), with their raw mappings. Deferred proofs
    /// stash this at defer time (stable custody across the proving
    /// scan's death); the drain absorbs it exactly like a fresh
    /// harvest. Verdicts (rejections, refusals, claims) stay behind:
    /// the extraction carries pins, never store verdicts. `None`
    /// when the own file resolves nowhere here (a missing entry
    /// dependency merely skips: the file still stages, and the
    /// later bind reports the unpinned entry loudly per entry).
    pub(crate) fn extract_proof_pins(
        &self,
        object: PinnedObjectId,
        module: &ScannedModule,
    ) -> Option<PinnedObjects> {
        if !self.by_id.contains_key(&object) {
            return None;
        }
        let mut out = PinnedObjects::empty();
        out.overlay_uncertain = self.overlay_uncertain;
        out.changed.set(self.changed.get());
        out.next_id = self.next_id;
        // One pass: collect every wanted id first (the own file
        // plus each resolvable table-entry dependency), then sweep
        // `raw_to_id` once. Taking per wanted id repeats the walk
        // per dependency.
        let mut wanted: BTreeSet<PinnedObjectId> = BTreeSet::from([object]);
        for entry in module.tables.iter().flat_map(|table| &table.entries) {
            let Some(raw) = RawObjectInstance::scanned(module, entry.object, &entry.object_path)
            else {
                continue;
            };
            if let Some(id) = self.raw_to_id.get(&raw).copied() {
                wanted.insert(id);
            }
        }
        for id in &wanted {
            if let Some(entry) = self.by_id.get(id) {
                out.by_id.insert(*id, entry.clone());
            }
        }
        for (raw, mapped) in self.raw_to_id.iter() {
            if wanted.contains(mapped) {
                out.raw_to_id.insert(raw.clone(), *mapped);
            }
        }
        Some(out)
    }

    /// Removes one reclaimable carrier-only object: its entry, its raw
    /// mappings, and any dangling claim/target/raw references to it.
    /// The caller proves no row, claim, alias, slot, selection,
    /// manifest, prearm or context owner still needs the id; this
    /// scrubs defensively so a missed claimant cannot strand. Returns
    /// true when an entry was removed. Synchronous, like
    /// [`Self::remove_view_except`]: retirement paces at one stride
    /// of drops per assembly upstream and one stride of removals
    /// per rebuild at the prune, so closes stay bounded without a
    /// handoff.
    pub(crate) fn remove_unowned_object(&mut self, id: PinnedObjectId) -> bool {
        if !self.by_id.contains_key(&id) {
            return false;
        }
        self.bump_revision();
        self.by_id.remove(&id);
        let raws: Vec<RawObjectInstance> = self
            .raw_to_id
            .iter()
            .filter(|&(_, mapped)| *mapped == id)
            .map(|(raw, _)| raw.clone())
            .collect();
        for raw in &raws {
            self.raw_to_id.remove(raw);
        }
        for owned in self.raw_ownership.values_mut() {
            for raw in &raws {
                owned.remove(raw);
            }
        }
        self.scrub_proven_targets(std::iter::once(id));
        for claims in self.ownership.values_mut() {
            claims.tables.retain(|claimed| *claimed != id);
            claims.targets.retain(|(claimed, _)| *claimed != id);
            claims.pins.retain(|claimed| *claimed != id);
        }
        true
    }

    /// Keeps only the objects in `keep` and hands back every other
    /// entry, in one indexed pass over each layer (the same end state
    /// as [`Self::remove_unowned_object`] per dropped id, without its
    /// whole-map scan per id). The returned entries own their opened
    /// files: the caller hands them to the pass reclaim so no close
    /// runs on its thread. Ids in `keep` that are not pinned are
    /// ignored.
    pub(crate) fn retain_only(&mut self, keep: &BTreeSet<PinnedObjectId>) -> DisplacedPins {
        if self.by_id.keys().all(|id| keep.contains(id)) {
            return DisplacedPins(Vec::new());
        }
        self.bump_revision();
        let mut removed = BTreeSet::new();
        let mut displaced = Vec::new();
        for (id, entry) in std::mem::take(&mut self.by_id) {
            if keep.contains(&id) {
                self.by_id.insert(id, entry);
            } else {
                removed.insert(id);
                displaced.push(entry);
            }
        }
        let mut removed_raws = BTreeSet::new();
        self.raw_to_id.retain(|raw, mapped| {
            let kept = !removed.contains(mapped);
            if !kept {
                removed_raws.insert(raw.clone());
            }
            kept
        });
        if !removed_raws.is_empty() {
            for owned in self.raw_ownership.values_mut() {
                owned.retain(|raw| !removed_raws.contains(raw));
            }
        }
        self.scrub_proven_targets(removed.iter().copied());
        for claims in self.ownership.values_mut() {
            claims.tables.retain(|claimed| !removed.contains(claimed));
            claims
                .targets
                .retain(|(claimed, _)| !removed.contains(claimed));
            claims.pins.retain(|claimed| !removed.contains(claimed));
        }
        DisplacedPins(displaced)
    }

    /// Keep-respect tripwire (debug/test builds only; compiled out in
    /// release): every id the caller computed into `keep` must still
    /// resolve after the removal. Callers invoke it right after their
    /// `remove_view_except` when they computed a keep set, so a purge
    /// of a retained object fails at the site instead of surfacing as
    /// a dangling module downstream.
    pub(crate) fn debug_assert_keep_respected(&self, keep: &BTreeSet<PinnedObjectId>) {
        debug_assert!(
            keep.iter().all(|id| self.summary(*id).is_some()),
            "view removal purged an object retained modules still reference"
        );
    }

    /// Whether `module`'s own file raw and every table-entry
    /// dependency raw already file under `view` with live committed
    /// identities behind them. Learned tables consult this before
    /// absorbing a proof's pins: only a module with a gap re-absorbs.
    pub(crate) fn module_aliased_under(&self, module: &ScannedModule, view: ProcessViewId) -> bool {
        let owned = self.raw_ownership.get(&view);
        let aliased = |raw: &RawObjectInstance| {
            owned.is_some_and(|owned| owned.contains(raw))
                && self
                    .raw_to_id
                    .get(raw)
                    .is_some_and(|id| self.by_id.contains_key(id))
        };
        let Some(own) = RawObjectInstance::scanned(module, module.key, &module.path) else {
            return false;
        };
        if !aliased(&own) {
            return false;
        }
        module
            .tables
            .iter()
            .flat_map(|table| &table.entries)
            .filter_map(|entry| {
                RawObjectInstance::scanned(module, entry.object, &entry.object_path)
            })
            .all(|raw| aliased(&raw))
    }

    /// Ownership rows filed under `view`: the committed size a capped
    /// alias caller measures its fresh-row allowance against.
    pub(crate) fn owned_raw_count_under(&self, view: ProcessViewId) -> usize {
        self.raw_ownership.get(&view).map_or(0, |owned| owned.len())
    }

    /// Files scan-owned raw aliases for `module` — its own file plus
    /// every table-entry dependency already in `raw_to_id` — under
    /// `view`, with pin claims keeping the entries' custody.
    /// Run-persistent learned tables persist their bindable identity
    /// under the reserved owner through this: the proving view's
    /// later retirement or refresh then prunes only its own rows,
    /// never the learned module's. Raws with no committed identity
    /// (an absorb rejection) are skipped, so their bind still fails
    /// loudly per entry. At most `max_new` fresh ownership rows file
    /// (own file first, then entry dependencies in order); the rest
    /// refuse and count in the returned tail. Already-owned raws
    /// still gain a missing pin claim without spending the budget.
    /// Idempotent within the allowance: repeated calls add nothing.
    /// The caller mirrors one computed allowance into every pin set
    /// it files, so the commit installs exactly the allowed subset.
    pub(crate) fn alias_scanned_module_under_capped(
        &mut self,
        module: &ScannedModule,
        view: ProcessViewId,
        max_new: usize,
    ) -> usize {
        self.bump_revision();
        let mut raws = Vec::new();
        if let Some(own) = RawObjectInstance::scanned(module, module.key, &module.path) {
            raws.push(own);
        }
        for entry in module.tables.iter().flat_map(|table| &table.entries) {
            if let Some(target) =
                RawObjectInstance::scanned(module, entry.object, &entry.object_path)
            {
                raws.push(target);
            }
        }
        let mut fresh_allowed = max_new;
        let mut refused = 0usize;
        for raw in raws {
            let Some(id) = self.raw_to_id.get(&raw).copied() else {
                continue;
            };
            if !self.by_id.contains_key(&id) {
                continue;
            }
            if self
                .raw_ownership
                .get(&view)
                .is_some_and(|owned| owned.is_fresh() && owned.contains(&raw))
            {
                let claims = self.ownership.entry(view).or_default();
                if !claims.pins.contains(&id) {
                    claims.pins.push(id);
                }
                continue;
            }
            if fresh_allowed == 0 {
                refused = refused.saturating_add(1);
                continue;
            }
            fresh_allowed -= 1;
            self.raw_ownership.entry(view).or_default().file_fresh(raw);
            let claims = self.ownership.entry(view).or_default();
            if !claims.pins.contains(&id) {
                claims.pins.push(id);
            }
        }
        refused
    }

    /// Whether `source`'s pins for `module` contradict this store: any
    /// shared raw observation (the module's own file or a table-entry
    /// dependency) whose digests are both present, non-empty and
    /// unequal. A missing digest proves no change (production pins
    /// always carry one), mirroring the harvest generation check; a
    /// conflict means aliasing here would bind the proof's tables
    /// against a different physical file.
    pub(crate) fn proving_pins_conflict(
        &self,
        source: &PinnedObjects,
        module: &ScannedModule,
    ) -> bool {
        let mut raws = Vec::new();
        if let Some(own) = RawObjectInstance::scanned(module, module.key, &module.path) {
            raws.push(own);
        }
        for entry in module.tables.iter().flat_map(|table| &table.entries) {
            if let Some(dep) = RawObjectInstance::scanned(module, entry.object, &entry.object_path)
            {
                raws.push(dep);
            }
        }
        raws.iter().any(|raw| {
            source
                .digest_for_raw(raw)
                .zip(self.digest_for_raw(raw))
                .is_some_and(|(incoming, mine)| incoming != mine)
        })
    }

    /// One raw observation's digest in this store, when an entry maps
    /// it and carries a non-empty digest.
    pub(super) fn digest_for_raw(&self, raw: &RawObjectInstance) -> Option<&str> {
        self.raw_to_id
            .get(raw)
            .copied()
            .and_then(|id| self.summary(id))
            .map(|summary| summary.sha256)
            .filter(|digest| !digest.is_empty())
    }

    /// Drops one view's ownership claims while keeping every pin
    /// resolvable: the except-carry shape (`remove_view_except` with a
    /// keep set) without the purge. In production only the central
    /// post-bind scrub calls this, for views outside the claim authority
    /// (tests shape carried fixtures with it directly) — a retained
    /// table supplies exact attached targets without filing claims under
    /// a retired process. Carried ids (resolvable, claimless) stay spared
    /// by every later purge. The view's scan custody stays (raw mappings
    /// are never removed here) but is retagged as carry
    /// ([`CarryCause::ClaimsDenied`]): a denied view is not a live
    /// generation. Never removes pins, raw mappings, or another view's
    /// claims.
    pub(crate) fn drop_view_claims(&mut self, view: ProcessViewId) {
        let mut changed = self.ownership.remove(&view).is_some();
        // A denied view's custody rides as carry evidence for its carried
        // modules, never as a live generation's fresh proof or fence.
        if let Some(custody) = self.raw_ownership.get_mut(&view)
            && custody.is_fresh()
        {
            custody.carry(CarryCause::ClaimsDenied);
            changed = true;
        }
        if changed {
            self.bump_revision();
        }
    }

    /// The one pin opened for a manifest object before it is absorbed into the
    /// capture set. Used only to compare that opened object with scan-owned pins.
    /// Same-id duplicates (a manifest and a pre-arm alias merged onto one
    /// object) are one answer, not ambiguity.
    pub fn id_for_path(&self, path: &str) -> Option<PinnedObjectId> {
        let path = normalize_target_path(path)?;
        let mut ids = self
            .raw_to_id
            .iter()
            .filter_map(|(raw, id)| {
                (raw.mount_namespace.is_none() && raw.path == path).then_some(*id)
            })
            .collect::<BTreeSet<_>>()
            .into_iter();
        let first = ids.next()?;
        ids.next().is_none().then_some(first)
    }

    /// Resolves a manifest record only through the exact raw instance established
    /// when that record's path was opened. A bare raw key is never enough.
    pub fn id_for_manifest(&self, key: ObjectKey, path: &str) -> Option<PinnedObjectId> {
        self.raw_to_id
            .get(&RawObjectInstance::manifest(key, path.to_string())?)
            .copied()
    }

    /// Resolves a `--prearm-module` record only through the exact pre-arm raw
    /// instance established when that path was opened (packet 6.13). A bare
    /// raw key is never enough, and a manifest alias never satisfies a
    /// pre-arm lookup: sources stay distinct even on one merged object.
    pub(crate) fn id_for_prearm(&self, key: ObjectKey, path: &str) -> Option<PinnedObjectId> {
        self.raw_to_id
            .get(&RawObjectInstance::prearm(key, path.to_string())?)
            .copied()
    }

    /// Whether this object carries a pre-arm alias: it was named by
    /// `--prearm-module`, however many other sources describe it.
    pub(crate) fn has_prearm(&self, id: PinnedObjectId) -> bool {
        self.raw_to_id
            .iter()
            .any(|(raw, observed)| *observed == id && raw.prearm)
    }

    /// Total pinned object bytes, saturating: the shared manifest+pre-arm
    /// byte accounting base (packet 6.13, R2-D1-3).
    pub(crate) fn pinned_object_bytes(&self) -> u64 {
        self.by_id.values().fold(0u64, |total, entry| {
            total.saturating_add(entry.pin.parts().1)
        })
    }

    /// Re-files one manifest alias split by pre-6.8 overlayfs onto its scan pin.
    ///
    /// On mainline kernels before 6.8 the helper records the maps/backing key
    /// while this capture pins the opened fd under the overlay key, and
    /// retargeting rewrites the record to the scan pin's backing key — so the
    /// exact join misses: neither the scan alias (wrong namespace) nor the
    /// manifest alias (wrong key) matches the recorded identity. The alias is
    /// re-filed onto the scan pin if and only if the halves prove to be one
    /// physical file: the manifest pin's retained fd must render exactly the
    /// recorded key through the shared self-mapping probe (never inode-only),
    /// and exactly one scan pin must carry the recorded key with the same
    /// complete opened-file identity. Every downstream exact join — plan
    /// lowering, the engine merge, per-function targets — then resolves one
    /// provider, with the scan pin's maps key canonical for the report and
    /// its retained fd canonical for attach, exactly as on >= 6.8. Any
    /// ambiguity, any probe refusal, or an already-exact alias leaves the
    /// pins untouched, so a >= 6.8 capture never consults the probe here.
    /// Retires a split-alias entry the refile just unlinked: when no raw
    /// and no ownership claim references it anymore, its carried proofs
    /// scrub with it and the entry is removed. Both split refiles share
    /// this; a still-referenced entry stays untouched.
    pub(super) fn retire_unreferenced_alias(&mut self, id: PinnedObjectId) {
        let referenced = self.raw_to_id.values().any(|kept| *kept == id)
            || self.ownership.values().any(|claims| {
                claims.tables.contains(&id)
                    || claims.pins.contains(&id)
                    || claims.targets.iter().any(|(kept, _)| *kept == id)
            });
        if !referenced {
            self.scrub_proven_targets([id]);
            self.by_id.remove(&id);
            self.bump_revision();
        }
    }

    pub(crate) fn refile_split_manifest_alias(
        &mut self,
        recorded: ObjectKey,
        path: &str,
        budget: &mut CaptureWorkBudget,
        probe: &impl SelfMappingProbe,
    ) {
        if self.id_for_manifest(recorded, path).is_some() {
            return;
        }
        let Some(normalized) = normalize_target_path(path) else {
            return;
        };
        // The one manifest pin filed for this path, under its fd key. More
        // than one is a genuine change during discovery, not a split.
        // Pre-arm aliases file separately and never join this count.
        let mut manifest_aliases = self.raw_to_id.iter().filter(|(raw, _)| {
            raw.mount_namespace.is_none() && !raw.prearm && raw.path == normalized
        });
        let Some((manifest_raw, manifest_id)) = manifest_aliases.next() else {
            return;
        };
        if manifest_aliases.next().is_some() {
            return;
        }
        let manifest_raw = manifest_raw.clone();
        let manifest_id = *manifest_id;
        let Some(manifest_entry) = self.by_id.get(&manifest_id) else {
            return;
        };
        // The manifest pin must own its entry alone; otherwise retiring it
        // would strand another record's alias.
        if self
            .raw_to_id
            .values()
            .filter(|id| **id == manifest_id)
            .count()
            != 1
        {
            return;
        }
        // The split, proved exactly as the scan path proves it: this opened fd
        // may stand for the recorded maps identity only when the kernel
        // renders it exactly there.
        let fd_key = object_key(manifest_entry.mapping);
        if !opened_file_matches_maps(&manifest_entry.file, fd_key, recorded, budget, probe) {
            return;
        }
        // The scan pin retargeting chose for this record: the recorded key,
        // the same opened file. Same-key same-file pins merge at absorb, so
        // more than one match is ambiguity, never identity.
        let mut scans = BTreeSet::new();
        for (raw, id) in &self.raw_to_id {
            if raw.mount_namespace.is_none() || raw.key != recorded {
                continue;
            }
            if self.exactly_matches(*id, self, manifest_id) {
                scans.insert(*id);
            }
        }
        if scans.len() != 1 {
            return;
        }
        let scan_id = *scans.first().unwrap();
        if !self.by_id.contains_key(&scan_id) {
            return;
        }
        self.bump_copy_version();
        self.raw_to_id.remove(&manifest_raw);
        self.retire_unreferenced_alias(manifest_id);
        self.raw_to_id.insert(
            RawObjectInstance {
                mount_namespace: None,
                key: recorded,
                path: normalized,
                prearm: false,
                pre_copy_up: false,
            },
            scan_id,
        );
    }

    /// Re-files one pre-arm alias split by pre-6.8 overlayfs onto its scan pin.
    ///
    /// The pre-arm twin of
    /// [`refile_split_manifest_alias`](Self::refile_split_manifest_alias):
    /// the scan files the maps/backing key while the pre-arm pin files the
    /// opened fd's overlay key, so the absorb keeps two objects whose
    /// complete opened identities agree — and the candidate then bails on
    /// the same exact provider twice. The join needs no fresh probe: the
    /// fd-keyed entry carries the pin-time self-mapping proof
    /// (`Entry::probed_maps_key`) — filed by pre-arm pinning and preserved
    /// across same-file merges — and the scan pin's own acceptance proved
    /// its fd renders at its maps key. The alias moves only when exactly
    /// one scan pin carries the proved maps key with the same complete
    /// opened-file identity; the scan pin's maps key stays canonical and
    /// its retained fd stays canonical for attach, exactly as on >= 6.8
    /// where the absorb merges the two. The pre-arm raw keeps its own fd
    /// key, so `id_for_prearm` still resolves the operator input after the
    /// move. Unlike the manifest twin this moves only its own alias and
    /// never requires owning the entry alone: a manifest alias may share
    /// the fd-keyed entry, and the engine re-files pre-arm first so the
    /// manifest twin runs after onto an alone entry. Any ambiguity, any
    /// missing pin-time proof, or an already-joined alias leaves the pins
    /// untouched, so a >= 6.8 capture never moves an alias here.
    pub(crate) fn refile_split_prearm_alias(&mut self, path: &str) {
        let Some(normalized) = normalize_target_path(path) else {
            return;
        };
        // The one pre-arm alias filed for this path. More than one is a
        // genuine change during discovery, not a split. Manifest and scan
        // aliases file separately and never join this count.
        let mut prearm_aliases = self.raw_to_id.iter().filter(|(raw, _)| {
            raw.mount_namespace.is_none() && raw.prearm && raw.path == normalized
        });
        let Some((prearm_raw, prearm_id)) = prearm_aliases.next() else {
            return;
        };
        if prearm_aliases.next().is_some() {
            return;
        }
        let prearm_raw = prearm_raw.clone();
        let prearm_id = *prearm_id;
        // Already joined: the alias shares its object with a scan alias, as
        // the absorb files it on >= 6.8. Exact captures never reach further.
        if self
            .raw_to_id
            .iter()
            .any(|(raw, id)| *id == prearm_id && raw.mount_namespace.is_some())
        {
            return;
        }
        // The split, proved at pin time: this opened fd may stand for the
        // recorded maps identity only when the kernel rendered it exactly
        // there. Without that proof there is no split to re-file.
        let Some(recorded) = self
            .by_id
            .get(&prearm_id)
            .and_then(|entry| entry.probed_maps_key)
        else {
            return;
        };
        // The scan pin for this file: the recorded key, the same opened
        // file. Same-key same-file pins merge at absorb, so more than one
        // match is ambiguity, never identity.
        let mut scans = BTreeSet::new();
        for (raw, id) in &self.raw_to_id {
            if raw.mount_namespace.is_none() || raw.key != recorded {
                continue;
            }
            if self.exactly_matches(*id, self, prearm_id) {
                scans.insert(*id);
            }
        }
        if scans.len() != 1 {
            return;
        }
        let scan_id = *scans.first().unwrap();
        if !self.by_id.contains_key(&scan_id) {
            return;
        }
        self.bump_copy_version();
        self.raw_to_id.remove(&prearm_raw);
        self.retire_unreferenced_alias(prearm_id);
        self.raw_to_id.insert(prearm_raw, scan_id);
    }
}
