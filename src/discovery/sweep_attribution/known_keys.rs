//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/sweep_attribution.rs
//!
//! Attribution losses and the index of already known object keys.

use super::*;

/// Why one unselected process mapping a known provider object was not
/// attributed to it. Counted per category at scope level; the per-pid
/// reason goes to the process table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum AttributionLoss {
    /// The pidfd/start-time pin stopped naming the generation (exit and
    /// reuse, or a turnover the confirmation could not prove).
    GenerationChanged,
    /// The exe identity changed across the confirmation read (an exec), or
    /// no longer equals the caller incarnation reconcile admitted.
    ExecChanged,
    /// The pin, exe identity, start time, or maps could not be read.
    ConfirmUnreadable,
    /// The confirmed mapping of the known object reads ` (deleted)`.
    DeletedMapping,
    /// The matched object's pin changed (`(ino, size, ctime)`) after the
    /// confirmation reads.
    ObjectChanged,
    /// The key is known from a deep scan but names no single, comparable,
    /// non-rejected pinned object (a rejected or unbound key, an overlay
    /// collapse, an alias, or an unusable pathname).
    KeyRejected,
    /// The object lives on a filesystem whose inode numbers are not unique
    /// per device (FUSE, network filesystems, tmpfs mounted `inode32` or
    /// whose mount cannot be resolved): a maps key cannot name it.
    InodeNotUnique,
    /// The confirmation read hit a capture work, I/O, or deadline ceiling.
    Budget,
    /// The key matched, but a mapped range at it is another file (a maps
    /// key collision: btrfs subvolumes, overlayfs).
    IdentityMismatch,
    /// The key needs the `map_files` proof and it could not be read (no
    /// `CAP_SYS_ADMIN`/`CAP_CHECKPOINT_RESTORE`).
    MapFilesUnavailable,
    /// A range confirmed inside the pin was no longer one mapping when its
    /// `map_files` entry was read (unmapped or remapped during the
    /// confirmation): the proof is impossible this pass, not unprivileged.
    MappingChanged,
    /// The key needs the kernel proof (overlayfs or an unproven
    /// filesystem) and its kernel run was unavailable: no userspace
    /// `(dev, ino)` fallback, never an edge.
    OverlayKernelUnavailable,
    /// The kernel said that the mapping is another file than the one with this
    /// key that was read, as after a change on an overlay.
    AnotherFile,
}

impl AttributionLoss {
    pub(crate) const ALL: [AttributionLoss; 13] = [
        Self::GenerationChanged,
        Self::ExecChanged,
        Self::ConfirmUnreadable,
        Self::DeletedMapping,
        Self::ObjectChanged,
        Self::KeyRejected,
        Self::InodeNotUnique,
        Self::Budget,
        Self::IdentityMismatch,
        Self::MapFilesUnavailable,
        Self::MappingChanged,
        Self::OverlayKernelUnavailable,
        Self::AnotherFile,
    ];

    /// Whether the pass over a cgroup fails for all when one program has this
    /// loss. A missing proof on an overlay is a gap of that program alone, as
    /// in its own scan: it waits for its answer, or it maps another file.
    pub(crate) fn fails_the_pass(self) -> bool {
        !matches!(self, Self::OverlayKernelUnavailable | Self::AnotherFile)
    }

    /// The loss that a published reason begins with.
    pub(crate) fn named_by(reason: &str) -> Option<Self> {
        let label = reason.split([':', ' ']).next()?;
        Self::ALL.into_iter().find(|loss| loss.label() == label)
    }

    /// Stable category label (`scan.attribution_losses` keys).
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::GenerationChanged => "generation_changed",
            Self::ExecChanged => "exec_changed",
            Self::ConfirmUnreadable => "confirm_unreadable",
            Self::DeletedMapping => "deleted_mapping",
            Self::ObjectChanged => "object_changed",
            Self::KeyRejected => "key_rejected",
            Self::InodeNotUnique => "inode_not_unique",
            Self::Budget => "budget",
            Self::IdentityMismatch => "identity_mismatch",
            Self::MapFilesUnavailable => "map_files_unavailable",
            Self::MappingChanged => "mapping_changed",
            Self::OverlayKernelUnavailable => "overlay_kernel_unavailable",
            Self::AnotherFile => "another_file",
        }
    }
}

/// How one provider-candidate key of an unselected process classifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyClass {
    /// Bound this pass to exactly one pinned object: attributable.
    Match(PinnedObjectId),
    /// A deep scan saw a module here, but the key cannot attribute.
    Ineligible(AttributionLoss),
    /// A complete deep scan mapped this key and found no module in it.
    Examined,
    /// No deep scan examined this key this pass.
    Unexamined,
}

/// One object a deep scan refused for sweep matching on a filesystem
/// without unique inode numbers: the named gap's facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RefusedObject {
    pub object: PinnedObjectId,
    pub key: ObjectKey,
    pub filesystem: &'static str,
}

/// What the index needs to ask of a pinned object. `PinnedObjects`
/// answers in production; tests script it.
pub(crate) trait ObjectChecks {
    /// `Some(filesystem)` for a filesystem without unique inode numbers.
    fn nonunique_inodes(&self, object: PinnedObjectId) -> Result<Option<&'static str>, String>;
    /// `Ok(true)` while the object still matches its pin.
    fn unchanged(&self, object: PinnedObjectId) -> Result<bool, String>;
    /// The held object's self-mapped `vm_file`: its identity is what
    /// another process's `map_files` range must equal before a maps key
    /// stands for it, unless the key is that identity on an allowlisted
    /// filesystem ([`MappedFile::key_is_identity`]).
    fn mapped_identity(&self, object: PinnedObjectId) -> Result<MappedFile, String>;
    /// The file of which `object` is a copy, if programs still map it under
    /// the same key.
    fn file_below(&self, _object: PinnedObjectId) -> Option<PinnedObjectId> {
        None
    }
}

impl ObjectChecks for crate::discovery::identity::PinnedObjects {
    fn nonunique_inodes(&self, object: PinnedObjectId) -> Result<Option<&'static str>, String> {
        self.nonunique_inode_filesystem(object)
    }

    fn unchanged(&self, object: PinnedObjectId) -> Result<bool, String> {
        self.object_unchanged(object)
    }

    fn mapped_identity(&self, object: PinnedObjectId) -> Result<MappedFile, String> {
        self.object_mapped_identity(object)
    }

    fn file_below(&self, object: PinnedObjectId) -> Option<PinnedObjectId> {
        self.file_below(object)
    }
}

/// The checks of a file a capture may be watching: the identity is the one
/// proven when the object was pinned. Mapping the file here would end every
/// process's load of it.
pub(crate) struct WatchedChecks<'a>(pub &'a crate::discovery::identity::PinnedObjects);

impl ObjectChecks for WatchedChecks<'_> {
    fn nonunique_inodes(&self, object: PinnedObjectId) -> Result<Option<&'static str>, String> {
        self.0.nonunique_inodes(object)
    }

    fn unchanged(&self, object: PinnedObjectId) -> Result<bool, String> {
        self.0.unchanged(object)
    }

    fn mapped_identity(&self, object: PinnedObjectId) -> Result<MappedFile, String> {
        self.0
            .pinned_mapped_identity(object)
            .or_else(|| Some(self.0.overlay_file(object)?.1))
            .ok_or_else(|| "the pinned file has no stored mapping identity".into())
    }
}

/// This pass's attributable keys: exact maps keys a deep scan bound to one
/// pinned object (with that object's `vm_file` identity), the keys
/// a deep scan saw as modules that cannot attribute, and the
/// provider-candidate keys complete deep scans opened and found to export
/// nothing wanted. Built once per pass from this pass's deep scans only —
/// there is no cross-pass state.
#[derive(Debug, Clone, Default)]
pub(crate) struct KnownKeyIndex {
    pub(super) by_key: BTreeMap<ObjectKey, (PinnedObjectId, StatFileId)>,
    /// The second file of a key whose object is a copy of it.
    pub(super) below: BTreeMap<ObjectKey, PinnedObjectId>,
    pub(super) ineligible: BTreeMap<ObjectKey, AttributionLoss>,
    /// Examined keys with every `vm_file` identity a deep scan examined
    /// under them (a key may name several files).
    pub(super) examined: BTreeMap<ObjectKey, BTreeSet<StatFileId>>,
    /// Matchable or examined keys that are their file's identity on an
    /// allowlisted filesystem: any range under them is that file, so they
    /// skip the per-range `map_files` stat (DR-C1b-3).
    pub(super) identity_keys: BTreeSet<ObjectKey>,
    /// Match keys whose held file sits on overlayfs or an unproven
    /// filesystem ([`MappedFile::is_overlay_or_unproven`], from the same
    /// `statfs` the index already reads — no new read): the sweep never
    /// falls back to userspace identity for them. Never an identity key.
    pub(super) overlay_keys: BTreeSet<ObjectKey>,
    /// Optional per-pass anchor equivalence classes. Only validated anchor
    /// aliases may be installed by a future proof adapter.
    pub(super) match_slots: BTreeMap<ObjectKey, BTreeSet<Slot>>,
    pub(super) examined_slots: BTreeMap<ObjectKey, BTreeSet<Slot>>,
}

impl KnownKeyIndex {
    /// `modules`: every deep-scanned module's maps key with the pinned
    /// object it bound to (`None`: no comparable pin). `match_keys`: the
    /// aggregate's `sweep_match_keys`. `examined`: the objects complete
    /// deep scans examined, from their own scan reads. Returns the index
    /// plus the objects refused on filesystems without unique inode
    /// numbers.
    pub(crate) fn build(
        modules: impl IntoIterator<Item = (ObjectKey, Option<PinnedObjectId>)>,
        match_keys: &BTreeMap<ObjectKey, PinnedObjectId>,
        examined: impl IntoIterator<Item = ExaminedObject>,
        checks: &dyn ObjectChecks,
    ) -> (Self, Vec<RefusedObject>) {
        let mut bound: BTreeMap<ObjectKey, BTreeSet<Option<PinnedObjectId>>> = BTreeMap::new();
        for (key, object) in modules {
            bound.entry(key).or_default().insert(object);
        }
        let mut index = Self::default();
        let mut refused = Vec::new();
        for (key, objects) in &bound {
            let mut below = None;
            let known = match_keys.get(key).copied().filter(|object| {
                below = checks.file_below(*object);
                (objects.iter()).all(|it| it.is_some() && (*it == Some(*object) || *it == below))
            });
            let Some(object) = known else {
                index.ineligible.insert(*key, AttributionLoss::KeyRejected);
                continue;
            };
            if let Some(below) = below {
                index.below.insert(*key, below);
            }
            match checks.nonunique_inodes(object) {
                Ok(None) => {}
                Ok(Some(filesystem)) => {
                    index
                        .ineligible
                        .insert(*key, AttributionLoss::InodeNotUnique);
                    refused.push(RefusedObject {
                        object,
                        key: *key,
                        filesystem,
                    });
                    continue;
                }
                // Unclassifiable: fail closed, never match by key alone.
                Err(_) => {
                    index.ineligible.insert(*key, AttributionLoss::KeyRejected);
                    continue;
                }
            }
            match checks.mapped_identity(object) {
                Ok(mapped) => {
                    if mapped.key_is_identity(*key) {
                        index.identity_keys.insert(*key);
                    }
                    if mapped.is_overlay_or_unproven() {
                        index.overlay_keys.insert(*key);
                    }
                    index.by_key.insert(*key, (object, mapped.identity));
                }
                // No privilege to read map_files: nothing can be proven.
                Err(_) => {
                    index
                        .ineligible
                        .insert(*key, AttributionLoss::MapFilesUnavailable);
                }
            }
        }
        for object in examined {
            if bound.contains_key(&object.key) {
                continue;
            }
            if object.key_is_identity {
                index.identity_keys.insert(object.key);
            }
            index
                .examined
                .entry(object.key)
                .or_default()
                .insert(object.identity);
        }
        (index, refused)
    }

    /// One object's index over caller-supplied candidate keys (demand
    /// path): the per-key checks of [`build`](Self::build) without the
    /// match-keys membership rule. The pass binds keys through deep
    /// scans; demand selects them from the pid's own maps and the same
    /// [`attribute_one`] proof decides each range, so an unproven key
    /// can only add proof work, never a match. No refused census:
    /// demand files losses into its own attribution, never the pass's.
    pub(crate) fn single_object(
        keys: impl IntoIterator<Item = ObjectKey>,
        object: PinnedObjectId,
        checks: &dyn ObjectChecks,
    ) -> Self {
        let mut index = Self::default();
        // Both checks are per object, not per key: read once.
        let nonunique = match checks.nonunique_inodes(object) {
            Ok(None) => None,
            Ok(Some(_)) => Some(AttributionLoss::InodeNotUnique),
            // Unclassifiable: fail closed, never match by key alone.
            Err(_) => Some(AttributionLoss::KeyRejected),
        };
        let mapped = checks.mapped_identity(object);
        for key in keys {
            if let Some(loss) = nonunique {
                index.ineligible.insert(key, loss);
                continue;
            }
            match &mapped {
                Ok(mapped) => {
                    if mapped.key_is_identity(key) {
                        index.identity_keys.insert(key);
                    }
                    if mapped.is_overlay_or_unproven() {
                        index.overlay_keys.insert(key);
                    }
                    index.by_key.insert(key, (object, mapped.identity));
                }
                // No privilege to read map_files: nothing can be proven.
                Err(_) => {
                    index
                        .ineligible
                        .insert(key, AttributionLoss::MapFilesUnavailable);
                }
            }
        }
        index
    }

    pub(crate) fn classify(&self, key: ObjectKey) -> KeyClass {
        if let Some((object, _)) = self.by_key.get(&key) {
            KeyClass::Match(*object)
        } else if let Some(loss) = self.ineligible.get(&key) {
            KeyClass::Ineligible(*loss)
        } else if self.examined.contains_key(&key) {
            KeyClass::Examined
        } else {
            KeyClass::Unexamined
        }
    }

    /// The keys whose ranges need the `map_files` proof in another
    /// process: every matchable and every examined key that is not its
    /// file's identity.
    pub(crate) fn map_files_keys(&self) -> BTreeSet<ObjectKey> {
        self.by_key
            .keys()
            .chain(self.examined.keys())
            .filter(|key| !self.identity_keys.contains(key))
            .copied()
            .collect()
    }

    /// A backend installs only complete, validated per-pass anchor alias
    /// classes. An empty class clears expectations and fails kernel proof.
    pub(crate) fn set_kernel_slots(
        &mut self,
        key: ObjectKey,
        slots: BTreeSet<Slot>,
    ) -> Result<(), &'static str> {
        let target = match self.classify(key) {
            KeyClass::Match(_) => &mut self.match_slots,
            KeyClass::Examined => &mut self.examined_slots,
            _ => return Err("the key has no comparable expected object"),
        };
        if slots.is_empty() {
            target.remove(&key);
        } else {
            target.insert(key, slots);
        }
        Ok(())
    }

    pub(crate) fn clear_kernel_slots(&mut self) {
        self.match_slots.clear();
        self.examined_slots.clear();
    }

    /// Whether any range under `key` is its file without a per-range stat.
    pub(super) fn key_is_identity(&self, key: ObjectKey) -> bool {
        self.identity_keys.contains(&key)
    }

    /// Whether `key` needs the kernel proof: overlayfs or an unproven
    /// filesystem, so userspace identity never proves it.
    pub(crate) fn is_overlay_key(&self, key: ObjectKey) -> bool {
        self.overlay_keys.contains(&key)
    }

    /// The match keys that need the kernel proof, for the ladder's
    /// no-fallback refusal.
    pub(crate) fn overlay_keys(&self) -> &BTreeSet<ObjectKey> {
        &self.overlay_keys
    }

    pub(super) fn match_identity(&self, key: ObjectKey) -> Option<StatFileId> {
        self.by_key.get(&key).map(|(_, identity)| *identity)
    }

    /// The pinned object and expected identity behind a match key, for the
    /// sweep witness (which borrows the held file, never a path reopen).
    pub(crate) fn match_pin(&self, key: ObjectKey) -> Option<(PinnedObjectId, StatFileId)> {
        self.by_key.get(&key).copied()
    }

    /// The object that `proofs` of a key's ranges are about.
    pub(super) fn proven_object(
        &self,
        key: ObjectKey,
        object: PinnedObjectId,
        proofs: &MappedIdentities,
        group: &[&MapEntry],
    ) -> PinnedObjectId {
        let is_below = (group.iter()).any(|entry| {
            proofs.get(&(entry.start, entry.end)) == Some(&RangeProof::WitnessedBelow)
        });
        let below = self.below.get(&key).filter(|_| is_below);
        below.copied().unwrap_or(object)
    }

    pub(super) fn examined_identities(&self, key: ObjectKey) -> Option<&BTreeSet<StatFileId>> {
        self.examined.get(&key)
    }

    #[cfg(test)]
    pub(crate) fn kernel_slots_for_test(&self, key: ObjectKey) -> Option<&BTreeSet<Slot>> {
        self.match_slots
            .get(&key)
            .or_else(|| self.examined_slots.get(&key))
    }
}
