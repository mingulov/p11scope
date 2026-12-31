//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;

impl PinnedObjects {
    /// Live owners of a learned-note key: distinct entries filing a
    /// raw under it — canonical pins and retained aliases alike —
    /// that are present. Witness-marked entries stay,
    /// since a pre mark is proven context on the observation rather
    /// than a different file. Callers decide ambiguity from the set.
    pub(super) fn live_note_owners(&self, key: ObjectKey) -> BTreeSet<PinnedObjectId> {
        let mut owners = BTreeSet::new();
        for (raw, id) in &self.raw_to_id {
            if raw.key != key {
                continue;
            }
            if self.by_id.contains_key(id) {
                owners.insert(*id);
            }
        }
        owners
    }

    /// Live owners of a learned-note key partitioned by complete
    /// opened-file identity: one group per distinct file filing the
    /// key. Same-file pins under two path spellings share a group;
    /// divergent twins never do. Greedy and deterministic (owners are
    /// visited in id order against each group's first member);
    /// groups are never empty.
    ///
    /// Cost: one full raw-map walk per call plus pairwise identity
    /// comparisons. Each comparison is memory-only until mapping,
    /// fd_dev, pin and digest all match, after which the
    /// inode-uniqueness probe may issue one `fstatfs` per side (plus,
    /// on tmpfs only, bounded mount-table reads) — so native calls
    /// happen only among mutually almost-identical files, never for
    /// divergent twins. Calls run per unjoined note at projection and
    /// terminal publication only, bounded by the 32-note learned cap
    /// with a handful of owners per key in practice (one canonical
    /// filing plus retained aliases and witness pairs): the same cost
    /// class and sites as the proof path's long-standing comparisons,
    /// and never on the per-event path.
    pub(super) fn note_owner_groups(&self, key: ObjectKey) -> Vec<BTreeSet<PinnedObjectId>> {
        let mut groups: Vec<BTreeSet<PinnedObjectId>> = Vec::new();
        for owner in self.live_note_owners(key) {
            let mut placed = false;
            for group in groups.iter_mut() {
                let member = group.iter().next().expect("groups never empty");
                if self.is_same_file(owner, self, *member) {
                    group.insert(owner);
                    placed = true;
                    break;
                }
            }
            if !placed {
                groups.push(BTreeSet::from([owner]));
            }
        }
        groups
    }

    /// Display identity backing an unjoined learned-note key: the one
    /// live identity filing it (shown with its digest), or the
    /// structured reason the row carries no file details. A poisoned
    /// key is ambiguous (its rejection proved same-key divergence),
    /// and so is a key two identities file. Same-file pins under two
    /// spellings are one identity and render the canonical spelling's
    /// details. Callers publish in every arm; a note never vanishes
    /// for lack of a pin.
    pub(crate) fn note_representation(&self, key: ObjectKey) -> NoteRepresentation<'_> {
        if self.rejected_keys.contains(&key) {
            return NoteRepresentation::Ambiguous;
        }
        let groups = self.note_owner_groups(key);
        if groups.len() != 1 {
            return if groups.is_empty() {
                NoteRepresentation::Unpinned
            } else {
                NoteRepresentation::Ambiguous
            };
        }
        let group = &groups[0];
        let canonical = group.iter().find(|id| {
            self.by_id
                .get(*id)
                .is_some_and(|entry| entry.raw.key == key)
        });
        let representative = canonical.or_else(|| group.iter().next()).copied();
        match representative.and_then(|id| self.summary(id)) {
            Some(pin) => NoteRepresentation::Detailed(pin),
            None => NoteRepresentation::Unpinned,
        }
    }

    /// Proof vote for one live owner: the pin-time self-mapping proof
    /// (`Entry::probed_maps_key`) names the maps key, and the one
    /// planned object answering that maps key
    /// ([`object_matches_key`](Self::object_matches_key), a selector)
    /// with the same complete opened-file identity
    /// ([`is_same_file`](Self::is_same_file), the authority)
    /// takes the note. Mirrors
    /// [`refile_split_prearm_alias`](Self::refile_split_prearm_alias).
    #[expect(
        clippy::disallowed_methods,
        reason = "a file is found by what a program has mapped; the owner compares it after that"
    )]
    pub(super) fn split_proof_target(
        &self,
        owner: PinnedObjectId,
        planned: &[PinnedObjectId],
    ) -> Option<PinnedObjectId> {
        let entry = self.by_id.get(&owner)?;
        let probed = entry.probed_maps_key?;
        let mut targets = BTreeSet::new();
        for target in planned {
            if !self.object_matches_key(
                *target,
                probed.device.major,
                probed.device.minor,
                probed.inode,
            ) {
                continue;
            }
            if !self.is_same_file(*target, self, owner) {
                continue;
            }
            targets.insert(*target);
        }
        if targets.len() == 1 {
            return targets.into_iter().next();
        }
        None
    }

    /// Resolve a learned-note key to the planned same-file object
    /// across a pre-6.8 overlay split, so the note folds onto the live
    /// row instead of publishing a ghost `prearm`-only row for the same
    /// file. The join follows merges and re-keys through the identity
    /// owner: every raw filing the note key routes — canonical fd pins
    /// and retained aliases (absorb re-keys, split refiles) alike —
    /// never canonical-key equality alone. Owners are counted by
    /// identity, not by raw: one identity group votes its join, while
    /// two identities refuse. Each member votes — a planned alias
    /// votes its adoption, a canonical pin its proof — and the note
    /// joins iff every vote names the same planned object; members
    /// that can vote neither way abstain. A planned alias votes
    /// without re-proving because every retained alias is proof-backed
    /// at creation: absorb re-keys only on same-file proof and
    /// [`refile_split_prearm_alias`](Self::refile_split_prearm_alias)
    /// refiles only on the pin-time self-mapping proof, while a
    /// divergent same-key pin either pair-files (second group, refused
    /// above), is refused without filing (no note stages), or poisons
    /// the key (rejected gate below) — so a voting alias never names a
    /// second live file. Anything else fails closed to `None` and the
    /// note keeps its own terminal record: a poisoned note key,
    /// several live identities, an unproven pin (never by
    /// key equality alone — inode numbers repeat across btrfs
    /// subvolumes and overlay layers), and genuinely distinct files.
    pub(crate) fn resolve_split_note_target(
        &self,
        learned_key: ObjectKey,
        planned: &[PinnedObjectId],
    ) -> Option<PinnedObjectId> {
        if self.rejected_keys.contains(&learned_key) {
            return None;
        }
        let groups = self.note_owner_groups(learned_key);
        if groups.len() != 1 {
            return None;
        }
        let mut votes = BTreeSet::new();
        for owner in &groups[0] {
            let entry = &self.by_id[owner];
            if planned.contains(owner) && entry.raw.key != learned_key {
                votes.insert(*owner);
            } else if let Some(target) = self.split_proof_target(*owner, planned) {
                votes.insert(target);
            }
        }
        if votes.len() == 1 {
            return votes.into_iter().next();
        }
        None
    }

    /// Resolve an exact-key learned note to its adopted owner: the
    /// unique planned object filed canonically under the note key,
    /// vetoed by contradiction. A duplicate note staged after the
    /// final projection still joins its adopted row; zero live
    /// claimants join uncontradicted (nothing disputes the adoption),
    /// while a rejected key, a dual adoption, several live identities,
    /// or a live group disagreeing with the adopted object all refuse
    /// — the note then publishes its own gapped record instead.
    pub(crate) fn resolve_exact_note_target(
        &self,
        learned_key: ObjectKey,
        planned: &[PinnedObjectId],
    ) -> Option<PinnedObjectId> {
        if self.rejected_keys.contains(&learned_key) {
            return None;
        }
        let mut adopted = None;
        for target in planned {
            let Some(entry) = self.by_id.get(target) else {
                continue;
            };
            if entry.raw.key != learned_key {
                continue;
            }
            if adopted.is_some() {
                return None;
            }
            adopted = Some(*target);
        }
        let adopted = adopted?;
        let groups = self.note_owner_groups(learned_key);
        if groups.len() > 1 {
            return None;
        }
        if let Some(group) = groups.first() {
            for member in group {
                if !self.is_same_file(*member, self, adopted) {
                    return None;
                }
            }
        }
        Some(adopted)
    }

    /// All held files under the key that can be the file `kernel`: one inode
    /// number can stand for several, such as a library and its changed copy.
    /// Where the kernel's file is not known, each of them can be it. None under a
    /// rejected key.
    pub(crate) fn files_under(
        &self,
        key: ObjectKey,
        kernel: Option<KernelFile>,
    ) -> BTreeSet<PinnedObjectId> {
        if self.rejected_keys.contains(&key) {
            return BTreeSet::new();
        }
        let mut files = self.live_note_owners(key);
        files.retain(|id| !are_apart(self.kernel_file(*id), kernel));
        files
    }

    /// Whether two objects are one file with the same bytes, also when it was
    /// touched between the two readings.
    pub(crate) fn is_same_file(
        &self,
        id: PinnedObjectId,
        other: &Self,
        other_id: PinnedObjectId,
    ) -> bool {
        let both = self.by_id.get(&id).zip(other.by_id.get(&other_id));
        both.is_some_and(|(one, other)| Relation::between(one, other) == Relation::Same)
    }

    /// Whether two objects are one file, whatever its bytes. No where that is not
    /// known.
    pub(crate) fn is_one_file(
        &self,
        id: PinnedObjectId,
        other: &Self,
        other_id: PinnedObjectId,
    ) -> bool {
        let both = self.by_id.get(&id).zip(other.by_id.get(&other_id));
        both.is_some_and(|(one, other)| Relation::between(one, other).is_one_file())
    }

    /// Exact equality of two pins: one file, read under the same metadata.
    pub fn exactly_matches(
        &self,
        id: PinnedObjectId,
        other: &Self,
        other_id: PinnedObjectId,
    ) -> bool {
        self.by_id
            .get(&id)
            .zip(other.by_id.get(&other_id))
            .is_some_and(|(left, right)| ordinary_identity_equal(left, right))
    }

    /// Whether `owned_timing_key(id)` would answer `Some`, without building
    /// (and allocating) the key.
    pub(crate) fn has_owned_timing_key(&self, id: PinnedObjectId) -> bool {
        self.by_id
            .get(&id)
            .is_some_and(|entry| !entry.sha256.is_empty())
    }

    /// For each of `ids` the first of them that is the same file with the same
    /// bytes. One without a proven digest is not in the answer.
    pub(crate) fn first_id_of_each_file(
        &self,
        ids: &BTreeSet<PinnedObjectId>,
    ) -> BTreeMap<PinnedObjectId, PinnedObjectId> {
        let mut by_digest: BTreeMap<&str, Vec<(PinnedObjectId, &Entry)>> = BTreeMap::new();
        let mut first_id = BTreeMap::new();
        for id in ids {
            let Some(entry) = self.by_id.get(id).filter(|it| !it.sha256.is_empty()) else {
                continue;
            };
            let files = by_digest.entry(&entry.sha256).or_default();
            let known = files
                .iter()
                .find(|(_, known)| Relation::between(*known, entry) == Relation::Same);
            let first = known.map_or(*id, |(first, _)| *first);
            if first == *id {
                files.push((*id, entry));
            }
            first_id.insert(*id, first);
        }
        first_id
    }

    pub(crate) fn owned_timing_key(&self, id: PinnedObjectId) -> Option<PinnedTimingKey> {
        let entry = self.by_id.get(&id)?;
        let first = entry.known_as();
        (!entry.sha256.is_empty()).then(|| PinnedTimingKey {
            mapping: first.mapping,
            fd_dev: first.fd_dev,
            pin: first.pin,
            sha256: Arc::from(entry.sha256.as_str()),
        })
    }

    /// Whether two target sets, whose IDs can belong to separate pin stores, are
    /// the same places in the same files ([`Self::is_same_file`]). Numeric IDs
    /// are never compared across stores. A place is what stands in a file: an
    /// offset, or a name with its offset.
    pub fn exactly_same_targets<T: Ord + Clone>(
        &self,
        targets: &BTreeSet<(PinnedObjectId, T)>,
        other: &Self,
        other_targets: &BTreeSet<(PinnedObjectId, T)>,
    ) -> bool {
        self.compare_targets(targets, other, other_targets, |ours, theirs| ours == theirs)
    }

    /// Whether any of `other_targets` is among `targets`, compared as in
    /// [`Self::exactly_same_targets`]. A
    /// getter-only manifest claims no table, only where its getters are:
    /// a decoded table that holds one of them at that exact place
    /// corroborates it, and a table that lacks one says nothing against it
    /// (a provider may publish its tables one getter at a time).
    pub fn shares_targets<T: Ord + Clone>(
        &self,
        targets: &BTreeSet<(PinnedObjectId, T)>,
        other: &Self,
        other_targets: &BTreeSet<(PinnedObjectId, T)>,
    ) -> bool {
        self.compare_targets(targets, other, other_targets, |ours, theirs| {
            !ours.is_disjoint(&theirs)
        })
    }

    /// The objects of `targets`; none when one is missing or has no digest.
    fn files_of<T>(
        &self,
        targets: &BTreeSet<(PinnedObjectId, T)>,
    ) -> Option<BTreeMap<PinnedObjectId, &Entry>> {
        let entry = |id| self.by_id.get(id).filter(|it| !it.sha256.is_empty());
        targets
            .iter()
            .map(|(id, _)| Some((*id, entry(id)?)))
            .collect()
    }

    fn compare_targets<T: Ord + Clone>(
        &self,
        targets: &BTreeSet<(PinnedObjectId, T)>,
        other: &Self,
        other_targets: &BTreeSet<(PinnedObjectId, T)>,
        compare: impl FnOnce(BTreeSet<(usize, T)>, BTreeSet<(usize, T)>) -> bool,
    ) -> bool {
        let (Some(ours), Some(theirs)) = (self.files_of(targets), other.files_of(other_targets))
        else {
            return false;
        };
        // Each file has one number here, whichever store and ID it comes from.
        let mut files: Vec<&Entry> = Vec::new();
        let mut numbers = Vec::new();
        for entry in ours.values().chain(theirs.values()).copied() {
            let known = files
                .iter()
                .position(|it| Relation::between(*it, entry) == Relation::Same);
            numbers.push(known.unwrap_or(files.len()));
            if known.is_none() {
                files.push(entry);
            }
        }
        let (of_ours, of_theirs) = numbers.split_at(ours.len());
        fn places<T: Ord + Clone>(
            targets: &BTreeSet<(PinnedObjectId, T)>,
            ids: Vec<PinnedObjectId>,
            numbers: &[usize],
        ) -> Option<BTreeSet<(usize, T)>> {
            let numbers: BTreeMap<_, _> = ids.into_iter().zip(numbers.iter().copied()).collect();
            let places: BTreeSet<_> = (targets.iter())
                .map(|(id, at)| (numbers[id], at.clone()))
                .collect();
            (places.len() == targets.len()).then_some(places)
        }
        let both = places(targets, ours.into_keys().collect(), of_ours).zip(places(
            other_targets,
            theirs.into_keys().collect(),
            of_theirs,
        ));
        both.is_some_and(|(ours, theirs)| compare(ours, theirs))
    }

    /// Resolves a scanned raw only when the resolving view proved it:
    /// the single per-view proof fence. A view whose own pin failed
    /// binds nothing through a peer's identical raw; every binder,
    /// queue and gap renderer funnels through here. Physical sharing
    /// still works: two views that each proved the same raw each own
    /// the same tuple.
    pub fn id_for_scanned(
        &self,
        module: &ScannedModule,
        key: ObjectKey,
        path: &str,
    ) -> Option<PinnedObjectId> {
        self.id_for_scanned_with_carry(module, key, path, false)
    }

    /// The pinned object of the module's own file, by the numbers that the scan of
    /// its program has for it.
    #[expect(
        clippy::disallowed_fields,
        reason = "the numbers of a scan, looked up among those of that scan"
    )]
    pub(crate) fn id_of_scanned(&self, module: &ScannedModule) -> Option<PinnedObjectId> {
        self.id_for_scanned(module, module.key, &module.path)
    }

    /// Raw-identity resolution without the per-view proof fence: the
    /// pinned object filed for a scanned raw, if any, regardless of
    /// which view proved it. Coverage, reclaim candidacy, harvest
    /// absorb gating and generation-digest comparison ask which
    /// object a row's file is, never whether the asking view proved
    /// it; those callers use this instead of [`Self::id_for_scanned`].
    /// Live binds keep the fence.
    pub(crate) fn id_for_raw_identity(
        &self,
        module: &ScannedModule,
        key: ObjectKey,
        path: &str,
    ) -> Option<PinnedObjectId> {
        self.raw_to_id
            .get(&RawObjectInstance::scanned(module, key, path)?)
            .copied()
    }

    /// Scan resolution with the custody generation read from its typed
    /// tag ([`CustodyGeneration`]). Fresh custody of the resolving view is
    /// proof; carried custody of the resolving view takes the own-custody
    /// branch only for a carried bind (`allow_carried`: the view is
    /// outside the rebuild's claim authority). Without it, a carried row
    /// is no stronger than any surviving alias: it still resolves through
    /// the alias fallthrough below whenever no view's fresh custody fences
    /// the raw. A reused numeric ID is kept apart from a previous
    /// generation by `release_view_id`, which clears the custody before
    /// the ID is reused, not by this check.
    pub(super) fn id_for_scanned_with_carry(
        &self,
        module: &ScannedModule,
        key: ObjectKey,
        path: &str,
        allow_carried: bool,
    ) -> Option<PinnedObjectId> {
        let raw = RawObjectInstance::scanned(module, key, path)?;
        if !crate::discovery::engine::Engine::is_process_generation_view(module.view) {
            // Reserved views (re-owned carriers, run-learned tables,
            // the probationary sentinel) bypass the proof fence
            // below: resolving one asks which object its file is
            // (coverage, reclaim candidacy, rebinding a decided row),
            // never whether a live view proved it. The fence would
            // refuse every such row that shares its file with a live
            // row. Raw identity is the whole question, and an
            // unmapped raw still resolves nowhere. The probationary
            // sentinel is itself a generation pin, but verdict-only:
            // its probe files nothing and resolves no ids. The
            // allocator mints sequential ids under view capacity, so
            // no live or scanned view can hold these ids and ride
            // this arm.
            return self.raw_to_id.get(&raw).copied();
        }
        if self
            .raw_ownership
            .get(&module.view)
            .is_some_and(|owned| (owned.is_fresh() || allow_carried) && owned.contains(&raw))
        {
            return self.raw_to_id.get(&raw).copied();
        }
        let id = self.raw_to_id.get(&raw).copied()?;
        // A raw alias that survives without fresh scan custody is
        // retained carry evidence: the alias itself was filed only after
        // the pin proved this exact namespace/key/path. Carried rows are
        // retirement metadata, not a live fence. Do not let a live view
        // ride a peer's proof, though: while any view's fresh custody
        // holds the identical raw, the proof belongs to someone else and
        // the fence stays closed (claims are not required: synthetic and
        // replace-preserved custody is fresh without them). Once every
        // fresh owner has retired, the claimless carried pin (including
        // proof-variant pre-copy-up rows) must remain resolvable.
        if self
            .raw_ownership
            .values()
            .any(|owned| owned.is_fresh() && owned.contains(&raw))
        {
            return None;
        }
        Some(id)
    }
}
