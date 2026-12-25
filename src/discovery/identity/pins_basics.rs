//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

impl PinnedObjects {
    /// An empty set: no objects pinned. For rendering tests that have no live
    /// process to pin objects from.
    pub fn empty() -> Self {
        Self {
            by_id: BTreeMap::new(),
            raw_to_id: RawToId::default(),
            rejected_keys: BTreeSet::new(),
            superseded_keys: BTreeSet::new(),
            refused_keys: BTreeSet::new(),
            proven_collision_keys: BTreeSet::new(),
            rewritten: BTreeMap::new(),
            ambiguous_keys: BTreeSet::new(),
            ambiguity_published: BTreeSet::new(),
            ownership: BTreeMap::new(),
            raw_ownership: BTreeMap::new(),
            proven_targets: BTreeSet::new(),
            next_id: 0,
            overlay_uncertain: false,
            changed: std::cell::Cell::new(false),
            revision: 0,
            copy_source: mint_pin_copy_cache_id(&NEXT_PIN_COPY_SOURCE),
            copy_version: 0,
        }
    }

    /// The current membership revision for the pin-sweep gate.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The current copy-generation fence: bumped by every mutation that
    /// must invalidate state derived from this set, including derived
    /// claim resets that do not change membership.
    pub fn copy_version(&self) -> u64 {
        self.copy_version
    }

    /// Whether two scan-produced pin sets carry identical identity
    /// content: every raw observation resolves to an entry with the same
    /// mapping identity, held-fd device, pin, digest, ABI, exports and
    /// proof flags, and the rejection, proven-collision, ambiguity,
    /// ownership, raw-ownership, supersede and carried-proof layers
    /// agree. Scan-local object ids, the held
    /// `File` handles and the per-object unchanged-check stamps are not
    /// content: ids are remapped by identity on absorb, and the stamps
    /// only ever move later under `check_unchanged`.
    pub(crate) fn same_pin_content(&self, other: &Self) -> bool {
        if self.rejected_keys != other.rejected_keys
            || self.refused_keys != other.refused_keys
            || self.proven_collision_keys != other.proven_collision_keys
            || self.ambiguous_keys != other.ambiguous_keys
            || self.ambiguity_published != other.ambiguity_published
            || self.overlay_uncertain != other.overlay_uncertain
            || self.changed.get() != other.changed.get()
            || self.superseded_keys != other.superseded_keys
            || self.raw_ownership != other.raw_ownership
            || self.raw_to_id.len() != other.raw_to_id.len()
            || self.by_id.len() != other.by_id.len()
        {
            return false;
        }
        let raws_of = |pins: &Self, id: PinnedObjectId| {
            pins.raw_to_id
                .iter()
                .filter(|(_, candidate)| **candidate == id)
                .map(|(raw, _)| raw.clone())
                .collect::<BTreeSet<_>>()
        };
        let claims_of = |pins: &Self| {
            pins.ownership
                .iter()
                .map(|(view, claims)| {
                    (
                        *view,
                        (
                            claims
                                .tables
                                .iter()
                                .map(|id| raws_of(pins, *id))
                                .collect::<Vec<_>>(),
                            claims
                                .targets
                                .iter()
                                .map(|(id, offset)| (raws_of(pins, *id), *offset))
                                .collect::<Vec<_>>(),
                            claims
                                .pins
                                .iter()
                                .map(|id| raws_of(pins, *id))
                                .collect::<Vec<_>>(),
                        ),
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        if claims_of(self) != claims_of(other) {
            return false;
        }
        // Carried function-entry proofs are a bind input (the strict
        // bind keeps carried offsets without re-proof), so the reuse
        // fence compares them like bound targets: same raw-backed
        // files at the same offsets, scan-local ids aside.
        let proven_of = |pins: &Self| {
            pins.proven_targets
                .iter()
                .map(|(id, offset)| (raws_of(pins, *id), *offset))
                .collect::<BTreeSet<_>>()
        };
        if proven_of(self) != proven_of(other) {
            return false;
        }
        self.raw_to_id.iter().all(|(raw, id)| {
            let (Some(entry), Some(other_entry)) = (
                self.by_id.get(id),
                other
                    .raw_to_id
                    .get(raw)
                    .and_then(|other_id| other.by_id.get(other_id)),
            ) else {
                return false;
            };
            entry.raw == other_entry.raw
                && entry.mapping == other_entry.mapping
                && entry.fd_dev == other_entry.fd_dev
                && entry.proof.same_reading(&other_entry.proof)
                && entry.path == other_entry.path
                && entry.sha256 == other_entry.sha256
                && entry.build_id == other_entry.build_id
                && entry.abi == other_entry.abi
                && entry.exports == other_entry.exports
                && entry.function_starts == other_entry.function_starts
                && entry.getter_present == other_entry.getter_present
                && entry.witness_fault == other_entry.witness_fault
                && entry.overlay == other_entry.overlay
                && entry.pre_copy_up == other_entry.pre_copy_up
                && entry.collapsed == other_entry.collapsed
                && entry.probed_maps_unproven == other_entry.probed_maps_unproven
                && entry.probed_maps_key == other_entry.probed_maps_key
                && entry.changed.get() == other_entry.changed.get()
                && match (&entry.mapped, &other_entry.mapped) {
                    (None, None) => true,
                    (Some(mapped), Some(other_mapped)) => {
                        mapped.identity == other_mapped.identity
                            && mapped.fs_magic == other_mapped.fs_magic
                    }
                    _ => false,
                }
        })
    }

    /// Cheap snapshot of the changed-latch flags: the global
    /// `provider_changed` bit plus every entry's per-object bit in
    /// capture-local id order. The First-candidate reuse fence compares
    /// this across the tick's two builds: `check_unchanged` latches
    /// through `Cell`s without bumping any version, so the
    /// revision/copy-version fence cannot see a between-builds latch.
    pub(crate) fn changed_flags_snapshot(&self) -> (bool, Vec<(PinnedObjectId, bool)>) {
        (
            self.changed.get(),
            self.by_id
                .iter()
                .map(|(id, entry)| (*id, entry.changed.get()))
                .collect(),
        )
    }

    pub(super) fn bump_revision(&mut self) {
        self.revision = self.revision.saturating_add(1);
        self.bump_copy_version();
    }

    pub(super) fn bump_copy_version(&mut self) {
        self.copy_version = self.copy_version.saturating_add(1);
    }

    /// Folds another pin set into this capture. Exact comparable identities merge;
    /// an equal raw `ObjectKey` with any unequal full identity rejects the whole group.
    pub fn absorb(&mut self, other: PinnedObjects) -> Vec<Skipped> {
        self.bump_revision();
        self.absorb_rewritten(&other);
        // Incoming proofs never transfer: the overlay heuristic can
        // join different files under one ID (the collapsed arm in
        // `insert_entry_with_aliases`), so an incoming proof must
        // re-prove here instead of remapping onto a possibly
        // different file. Dropping is fail-closed; the strict bind
        // re-proves. This set's own proofs are untouched.
        drop(other.proven_targets);
        let other_overlay_uncertain = other.overlay_uncertain;
        let other_raw_ownership = other.raw_ownership;
        let mut entries = other.by_id;
        let mut raws: BTreeMap<PinnedObjectId, Vec<RawObjectInstance>> = BTreeMap::new();
        for (raw, id) in other.raw_to_id {
            raws.entry(id).or_default().push(raw);
        }
        let mut skipped = Vec::new();
        let mut id_map = BTreeMap::new();
        for (old_id, mut instances) in raws {
            let Some(mut entry) = entries.remove(&old_id) else {
                continue;
            };
            let incoming_scan_only = instances.iter().all(|raw| raw.mount_namespace.is_some());
            let raw = instances.remove(0);
            entry.raw = raw.clone();
            let id = self.insert_entry_with_aliases(entry, incoming_scan_only, &mut skipped);
            if let Some(id) = id {
                id_map.insert(old_id, id);
                for raw in instances {
                    self.raw_to_id.insert(raw, id);
                }
            }
        }
        // Only replayable contradictions replay. `rejected_keys` also
        // carries unproven routing marks reapplied onto planning
        // scratches; those must not poison a proven peer when the
        // scratch is absorbed. A proven collision — including a
        // same-view refuse-then-file contradiction, which is marked
        // proven at its rejection site — is key-level fail-closed
        // evidence and keeps the same entry-removing routing refusal a
        // cross-partition collision takes.
        for key in other.proven_collision_keys.iter().copied() {
            self.reject_key(key);
        }
        self.proven_collision_keys
            .extend(other.proven_collision_keys.iter().copied());
        self.superseded_keys.extend(other.superseded_keys);
        for (view, key) in &other.refused_keys {
            if self
                .refused_keys
                .iter()
                .any(|(other_view, other_key)| *other_view != *view && *other_key == *key)
            {
                self.ambiguous_keys.insert(*key);
            }
        }
        self.refused_keys.extend(other.refused_keys.iter().copied());
        self.ambiguous_keys
            .extend(other.ambiguous_keys.iter().copied().filter(|key| {
                other.proven_collision_keys.contains(key)
                    || other.refused_keys.iter().any(|(_, refused)| refused == key)
            }));
        self.ambiguity_published.extend(
            other
                .ambiguity_published
                .iter()
                .copied()
                .filter(|key| other.proven_collision_keys.contains(key)),
        );
        for (view, claims) in other.ownership {
            let tables: Vec<_> = claims
                .tables
                .into_iter()
                .filter_map(|id| id_map.get(&id).copied())
                .filter(|id| self.by_id.contains_key(id))
                .collect();
            let targets: Vec<_> = claims
                .targets
                .into_iter()
                .filter_map(|(id, offset)| {
                    let id = id_map.get(&id).copied()?;
                    self.by_id.contains_key(&id).then_some((id, offset))
                })
                .collect();
            let pins: Vec<_> = claims
                .pins
                .into_iter()
                .filter_map(|id| id_map.get(&id).copied())
                .filter(|id| self.by_id.contains_key(id))
                .collect();
            // Idempotent claim merge: claims this set already files
            // gain no further copies — re-absorbing one proof's pins
            // (an identical re-proof, a per-tick apply harvest) stacks
            // nothing. The incoming batch itself still applies as filed
            // (the binder's per-table rows keep their shape); only
            // re-absorption dedups, against the pre-absorb rows.
            let ours = self.ownership.entry(view).or_default();
            let have_tables = ours.tables.clone();
            for id in tables {
                if !have_tables.contains(&id) {
                    ours.tables.push(id);
                }
            }
            let have_targets = ours.targets.clone();
            for target in targets {
                if !have_targets.contains(&target) {
                    ours.targets.push(target);
                }
            }
            let have_pins = ours.pins.clone();
            for id in pins {
                if !have_pins.contains(&id) {
                    ours.pins.push(id);
                }
            }
        }
        // Custody merges under its generation tag: incoming carry rows stay
        // carry (never promoted by a fresh set of the same numeric ID).
        for (view, mut custody) in other_raw_ownership {
            custody.retain(|raw| self.raw_to_id.contains_key(raw));
            self.raw_ownership.entry(view).or_default().merge(custody);
        }
        self.changed.set(self.changed.get() || other.changed.get());
        self.overlay_uncertain |= other_overlay_uncertain;
        self.publish_ambiguities(&mut skipped);
        self.debug_assert_claims_imply_fresh_custody();
        skipped
    }

    /// Whether this store files ownership claims (tables, targets or
    /// pins for any view). Deferred harvest remap sources must be
    /// claim-free: [`Self::absorb`] extends claims without dedup, so
    /// absorbing a claim-carrying source stacks its claims every
    /// time. `harvest_commit` debug-asserts this on its remap source.
    pub(crate) fn carries_ownership_claims(&self) -> bool {
        self.ownership.values().any(|claims| {
            !claims.tables.is_empty() || !claims.targets.is_empty() || !claims.pins.is_empty()
        })
    }

    /// Whether fresh pins for `modules` reprove the retained identities
    /// they name: every observed raw is freshly pinned, and absorbing
    /// the fresh set adds no skip and no rejection while resolving
    /// every raw to its retained ID. Side-effect-free (a scratch clone
    /// absorbs and is discarded); the caller keeps its own pins on
    /// success and reconciles through the ordinary identity path on
    /// failure. A maps-key match alone never suffices: the fresh
    /// observation must merge into the retained physical identities,
    /// including the dependencies table entries point into.
    pub(crate) fn fresh_pins_reprove(
        &self,
        incoming: &PinnedObjects,
        modules: &[ScannedModule],
    ) -> bool {
        let mut raws = Vec::new();
        for module in modules {
            let Some(own) = RawObjectInstance::scanned(module, module.key, &module.path) else {
                return false;
            };
            raws.push(own);
            for entry in module.tables.iter().flat_map(|table| &table.entries) {
                let Some(target) =
                    RawObjectInstance::scanned(module, entry.object, &entry.object_path)
                else {
                    return false;
                };
                raws.push(target);
            }
        }
        // Every observed raw must be freshly pinned: a pin failure
        // never silently inherits the retained identity.
        if raws.iter().any(|raw| !incoming.raw_to_id.contains_key(raw)) {
            return false;
        }
        let mut probe = self.clone();
        if !probe.absorb(incoming.clone()).is_empty() {
            return false;
        }
        if !probe.newly_rejected_keys(self).is_empty() {
            return false;
        }
        // Every observed raw must resolve to its retained ID: a fresh
        // observation that mints a new identity is a changed file,
        // not a reproof.
        for raw in &raws {
            match (self.raw_to_id.get(raw), probe.raw_to_id.get(raw)) {
                (Some(kept), Some(merged)) if kept == merged => {}
                _ => return false,
            }
        }
        true
    }

    /// Whether fresh pins positively disprove one observed module's
    /// retained identity: its own file or a table-entry dependency. A
    /// contradiction needs a fresh pin for the raw that names a
    /// different physical file than the retained entry (the same merge
    /// predicate absorption uses to file an observation).
    /// Missing evidence — no fresh pin, or no retained identity for
    /// the raw — is never a contradiction: an unobserved or unpinned
    /// member keeps the conservative path, only an observed
    /// disagreement refuses.
    pub(crate) fn fresh_pins_contradict_module(
        &self,
        incoming: &PinnedObjects,
        module: &ScannedModule,
    ) -> bool {
        let mut raws = Vec::new();
        let Some(own) = RawObjectInstance::scanned(module, module.key, &module.path) else {
            return true;
        };
        raws.push(own);
        for entry in module.tables.iter().flat_map(|table| &table.entries) {
            let Some(target) = RawObjectInstance::scanned(module, entry.object, &entry.object_path)
            else {
                return true;
            };
            raws.push(target);
        }
        for raw in &raws {
            let (Some(fresh_id), Some(kept_id)) =
                (incoming.raw_to_id.get(raw), self.raw_to_id.get(raw))
            else {
                continue;
            };
            let (Some(fresh), Some(kept)) = (incoming.by_id.get(fresh_id), self.by_id.get(kept_id))
            else {
                continue;
            };
            if !ordinary_identity_equal(kept, fresh) {
                return true;
            }
        }
        false
    }

    pub(crate) fn has_overlay_uncertainty(&self) -> bool {
        self.overlay_uncertain
    }

    /// A loader-only absorption may add its pin and scan ownership, but every
    /// retained provider input must still name the same held File and facts.
    /// This compares stored state only; attachment keeps its ordinary metadata
    /// and generation revalidation, rather than replacing them with this proof.
    pub(crate) fn preserves_provider_inputs_for_loader(
        &self,
        candidate: &Self,
        loader: PinnedObjectId,
    ) -> bool {
        if self.changed.get()
            || candidate.changed.get()
            || self.overlay_uncertain
            || candidate.overlay_uncertain
            || self.rejected_keys != candidate.rejected_keys
            || self.ambiguous_keys != candidate.ambiguous_keys
            || self.ambiguity_published != candidate.ambiguity_published
            || !candidate.by_id.contains_key(&loader)
            || candidate
                .by_id
                .keys()
                .any(|id| !self.by_id.contains_key(id) && *id != loader)
        {
            return false;
        }
        for (id, old) in &self.by_id {
            let Some(new) = candidate.by_id.get(id) else {
                return false;
            };
            if !old.file.ptr_eq(&new.file)
                || old.raw != new.raw
                || old.mapping != new.mapping
                || !old.proof.same_reading(&new.proof)
                || old.path != new.path
                || old.sha256 != new.sha256
                || old.build_id != new.build_id
                || old.abi != new.abi
                || old.exports != new.exports
                || old.function_starts != new.function_starts
                || old.overlay != new.overlay
                || old.collapsed != new.collapsed
            {
                return false;
            }
        }
        if self
            .raw_to_id
            .iter()
            .any(|(raw, id)| candidate.raw_to_id.get(raw) != Some(id))
            || candidate.raw_to_id.iter().any(|(raw, id)| {
                !self.raw_to_id.contains_key(raw)
                    && (*id != loader || raw.mount_namespace.is_none())
            })
            || (self.by_id.contains_key(&loader)
                && self.sources(loader) != candidate.sources(loader))
        {
            return false;
        }
        for (view, old) in &self.ownership {
            let Some(new) = candidate.ownership.get(view) else {
                return false;
            };
            if old.tables != new.tables
                || old.targets != new.targets
                || !new.pins.starts_with(&old.pins)
                || new.pins[old.pins.len()..].iter().any(|id| *id != loader)
            {
                return false;
            }
        }
        if candidate.ownership.iter().any(|(view, claims)| {
            !self.ownership.contains_key(view)
                && (!claims.tables.is_empty()
                    || !claims.targets.is_empty()
                    || claims.pins.iter().any(|id| *id != loader))
        }) {
            return false;
        }
        for (view, old) in &self.raw_ownership {
            if candidate
                .raw_ownership
                .get(view)
                .is_none_or(|new| new.generation() != old.generation() || !old.is_subset(new))
            {
                return false;
            }
        }
        // Generations already match for every view `self` holds (the
        // loop above), so only row membership is left to check here.
        candidate.raw_ownership.iter().all(|(view, raws)| {
            raws.iter().all(|raw| {
                self.raw_ownership
                    .get(view)
                    .is_some_and(|old| old.contains(raw))
                    || (raw.mount_namespace.is_some()
                        && candidate.raw_to_id.get(raw) == Some(&loader))
            })
        })
    }
}
