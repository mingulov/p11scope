//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! C1b: attribute callers independently of the deep-scan cap.
//!
//! Over `--max-scan-pids`, discovery deep-scans one representative per
//! provider group. Every other process used to be dropped. This module
//! attributes those unselected processes to provider objects a deep scan
//! already pinned this pass, using only their phase-1 maps snapshot and a
//! confirmation read — never a decode, a digest, or a new identity:
//!
//! - A key matches only by exact `(device, inode)` equality with a key a
//!   deep scan bound, this pass, to exactly one pinned, non-rejected
//!   object (`PinnedObjects::sweep_match_keys`). Overlay-collapsed and
//!   alias keys never match; neither does a key on a filesystem whose
//!   inode numbers are not unique (FUSE, network filesystems, tmpfs
//!   mounted `inode32` or whose mount cannot be resolved).
//! - Each phase-1 match is confirmed while the aggregate pins (and their
//!   fds) are held: a pidfd/start-time pin, the exe identity read before
//!   and after, a maps re-read, and `still_the_same()`. Only the
//!   confirmation snapshot attributes.
//! - A maps key is not one file (btrfs renders one device for every
//!   subvolume while inode numbers repeat across them), and `fstat` of the
//!   held fd is not comparable with maps (btrfs anon devices; pre-6.8
//!   overlayfs installs the backing file in the VMA). So every matched
//!   range must have the same kernel `vm_file` as the held object, both
//!   read through `map_files` — the target's range, read while the pin
//!   holds, and a self-mapping of the held fd (see
//!   `identity::FileIdentity` for why each side uses what). A different
//!   file is an `identity_mismatch` loss; an unprovable one (no
//!   `CAP_SYS_ADMIN`/`CAP_CHECKPOINT_RESTORE`) a `map_files_unavailable`
//!   loss. "Examined" keys need the same proof to count as examined.
//! - Only executable ranges make a caller (owner ruling A6, exec-only
//!   proof ranges): a key's non-executable ranges are neither proved nor
//!   counted, for matched and examined keys alike, so a process that maps
//!   a provider only without `x` (a scanner reading the file, `ld.so`'s
//!   first `r--` mapping) is not a caller and costs no proof. Every range
//!   selection goes through [`is_caller_range`].
//! - ` (deleted)` (and otherwise unusable) mapping paths never match.
//! - After the confirmations, each matched object is rechecked once
//!   (`object_unchanged`); a changed object drops its sweep attributions.
//!
//! Every loss is explicit and counted by category; nothing is silent. The
//! module is pure over its inputs: `/proc` access goes through
//! [`MemberProbe`], so the decisions are unit-testable.
//!
//! Privacy (allowlist-v1, "filesystem mapping names/metadata"): this reads
//! only maps, a pidfd, the start time, exe metadata, and the
//! `(st_dev, st_ino)` of mapped provider-candidate ranges — metadata, never
//! file contents. Paths come only from matched provider mappings.

use crate::discovery::caller_registry::{ColdMint, ExeIdentity};
use crate::discovery::identity::{
    ExaminedObject, FileIdentity, MapFilesDir, MappedFile, PinnedObjectId, target_paths_equal,
};
use crate::discovery::proof_stats::{ProofStatPool, RangeStat, stat_batch};
use crate::discovery::retained_member::RetainedGroupMember;
use crate::discovery::scan::{
    CaptureWorkBudget, IO_CEILING_REASON, MAPS_CEILING_REASON, MAPS_ENTRY_CEILING_REASON,
    SCAN_CLOCK_REASON, SCAN_DEADLINE_REASON, WORK_CEILING_REASON, duplicate_exec_coverage,
    is_provider_mapping,
};
use p11scope_manifest::maps::{MapEntry, MappedPath, ObjectKey, mapped_path};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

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
}

impl AttributionLoss {
    pub(crate) const ALL: [AttributionLoss; 12] = [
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
    ];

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
}

/// This pass's attributable keys: exact maps keys a deep scan bound to one
/// pinned object (with that object's `vm_file` identity), the keys
/// a deep scan saw as modules that cannot attribute, and the
/// provider-candidate keys complete deep scans opened and found to export
/// nothing wanted. Built once per pass from this pass's deep scans only —
/// there is no cross-pass state.
#[derive(Debug, Clone, Default)]
pub(crate) struct KnownKeyIndex {
    by_key: BTreeMap<ObjectKey, (PinnedObjectId, FileIdentity)>,
    ineligible: BTreeMap<ObjectKey, AttributionLoss>,
    /// Examined keys with every `vm_file` identity a deep scan examined
    /// under them (a key may name several files).
    examined: BTreeMap<ObjectKey, BTreeSet<FileIdentity>>,
    /// Matchable or examined keys that are their file's identity on an
    /// allowlisted filesystem: any range under them is that file, so they
    /// skip the per-range `map_files` stat (DR-C1b-3).
    identity_keys: BTreeSet<ObjectKey>,
    /// Match keys whose held file sits on overlayfs or an unproven
    /// filesystem ([`MappedFile::is_overlay_or_unproven`], from the same
    /// `statfs` the index already reads — no new read): the sweep never
    /// falls back to userspace identity for them. Never an identity key.
    overlay_keys: BTreeSet<ObjectKey>,
    /// Optional per-pass anchor equivalence classes. Only validated anchor
    /// aliases may be installed by a future proof adapter.
    match_slots: BTreeMap<ObjectKey, BTreeSet<Slot>>,
    examined_slots: BTreeMap<ObjectKey, BTreeSet<Slot>>,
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
            let single = match_keys
                .get(key)
                .copied()
                .filter(|object| objects.len() == 1 && objects.first() == Some(&Some(*object)));
            let Some(object) = single else {
                index.ineligible.insert(*key, AttributionLoss::KeyRejected);
                continue;
            };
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
    #[allow(dead_code)] // D3a tests the seam; D3b/D3c install real anchors.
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
    fn key_is_identity(&self, key: ObjectKey) -> bool {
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

    fn match_identity(&self, key: ObjectKey) -> Option<FileIdentity> {
        self.by_key.get(&key).map(|(_, identity)| *identity)
    }

    /// The pinned object and expected identity behind a match key, for the
    /// sweep witness (which borrows the held file, never a path reopen).
    pub(crate) fn match_pin(&self, key: ObjectKey) -> Option<(PinnedObjectId, FileIdentity)> {
        self.by_key.get(&key).copied()
    }

    fn examined_identities(&self, key: ObjectKey) -> Option<&BTreeSet<FileIdentity>> {
        self.examined.get(&key)
    }

    #[cfg(test)]
    pub(crate) fn kernel_slots_for_test(&self, key: ObjectKey) -> Option<&BTreeSet<Slot>> {
        self.match_slots
            .get(&key)
            .or_else(|| self.examined_slots.get(&key))
    }
}

/// `map_files` identities read for the mapped ranges that needed them,
/// keyed by `(start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Slot(pub u32);

/// Evidence answers a requested range only; keys, permissions and paths
/// continue to come from the pinned maps snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // D3a is userspace-only; D3c supplies kernel evidence.
pub(crate) enum RangeProof {
    MapFiles(FileIdentity),
    Kernel(Slot),
    KernelNone,
    NotMapped,
    Unavailable(String),
    /// The kernel run was unavailable for an overlay key, so the ladder
    /// refused the userspace proof without reading it: never an edge.
    /// Distinct from [`RangeProof::Unavailable`] (a read was attempted and
    /// failed), which keeps its own loss even for overlay keys.
    OverlayRefused,
    /// The K1 private witness session proved this overlay range is the
    /// held file in the kernel (no attach-set exclusions): joins like a
    /// sweep kernel proof. Only the sweep witness mints this, under its
    /// per-pass budget; budget exhaustion keeps [`RangeProof::OverlayRefused`].
    Witnessed,
}

impl From<Result<FileIdentity, String>> for RangeProof {
    fn from(result: Result<FileIdentity, String>) -> Self {
        match result {
            Ok(identity) => Self::MapFiles(identity),
            Err(error) if error == RANGE_NOT_MAPPED => Self::NotMapped,
            Err(error) => Self::Unavailable(error),
        }
    }
}

pub(crate) type MappedIdentities = BTreeMap<(u64, u64), RangeProof>;

/// A confirmation read that held: the generation the pin proved and the
/// maps snapshot read while it held, between two equal exe reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfirmedRead {
    pub start_time: u64,
    pub exe: ExeIdentity,
    pub entries: Vec<MapEntry>,
    /// The `map_files` identity of every confirmed caller range
    /// ([`is_caller_range`]) whose key needs that proof, read while the pin
    /// held.
    pub mapped: MappedIdentities,
}

/// What one confirmation concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Confirmation {
    Confirmed(ConfirmedRead),
    /// The process is provably gone: an ordinary exit, never a loss.
    Exited,
    Lost(AttributionLoss, String),
}

/// The `/proc` side of the confirmation, behind a seam.
pub(crate) trait MemberProbe {
    /// Confirm `pid`, statting the `map_files` entry of every confirmed
    /// caller range ([`proof_ranges`]) whose key is in `prove`.
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation;
    /// The `map_files` identities of `ranges` for a process with no match
    /// to confirm: only examined keys are being proven, so no pin is
    /// needed — a range that does not stat to an examined identity counts
    /// as unexamined.
    fn stat_ranges(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities;
    /// A recorded failure, if this probe replays one: replay probes
    /// drain their carried `Lost` confirmation here so the
    /// no-usable-match early return files it instead of dropping it as
    /// examined-clean. Live probes have nothing recorded and return
    /// `None` without reading. A carried `Confirmed`/`Exited` is left
    /// for the normal confirm path.
    fn take_ready_loss(&mut self) -> Option<(AttributionLoss, String)> {
        None
    }
}

/// One object an unselected process was attributed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MatchedObject {
    pub key: ObjectKey,
    pub object: PinnedObjectId,
    /// The confirmed mapping's pathname as the target renders it (lossy
    /// UTF-8; control-escaped wherever text is rendered).
    pub path: String,
    /// `duplicate_exec_coverage` over the confirmed entries of this key:
    /// parity with the deep scan's double-load evidence.
    pub double_loaded: bool,
}

/// One unselected process attributed by exact maps identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SweptMember {
    pub pid: u32,
    pub start_time: u64,
    pub exe: ExeIdentity,
    pub objects: Vec<MatchedObject>,
    /// Caller keys (keys with a caller range) in the confirmation snapshot
    /// no deep scan examined this pass.
    pub unexamined: usize,
}

/// One pass's sweep attribution over the unselected processes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SweepAttribution {
    pub members: Vec<SweptMember>,
    /// Per unselected pid (matched or not): caller keys no deep scan
    /// examined this pass. Only nonzero counts are kept.
    pub unexamined: BTreeMap<u32, usize>,
    /// The distinct caller keys behind `unexamined`.
    pub unexamined_objects: BTreeSet<ObjectKey>,
    /// Unselected pids whose phase-1 snapshot was unavailable.
    pub unavailable: usize,
    /// Losses by category: each pid counts once per category.
    pub losses: BTreeMap<AttributionLoss, usize>,
    /// The per-pid reason (first loss) for the process table.
    pub member_losses: BTreeMap<u32, (AttributionLoss, String)>,
    /// Unselected pids that exited before their confirmation.
    pub exited: BTreeSet<u32>,
    /// Confirmation reads attempted.
    pub probed: usize,
}

impl SweepAttribution {
    /// Distinct provider-candidate keys no deep scan examined (the capped
    /// record's `k`).
    pub(crate) fn unexamined_keys(&self) -> usize {
        self.unexamined_objects.len()
    }

    fn note_unexamined(&mut self, pid: u32, keys: &BTreeSet<ObjectKey>) {
        if !keys.is_empty() {
            self.unexamined.insert(pid, keys.len());
            self.unexamined_objects.extend(keys.iter().copied());
        }
    }

    /// Count one loss: a pid counts once per category, and its first loss
    /// is the process-table reason.
    fn note_loss(
        &mut self,
        pid: u32,
        loss: AttributionLoss,
        detail: String,
        seen: &mut BTreeSet<AttributionLoss>,
    ) {
        if seen.insert(loss) {
            *self.losses.entry(loss).or_default() += 1;
        }
        self.member_losses.entry(pid).or_insert((loss, detail));
    }
}

/// How one snapshot's provider-candidate keys classify against the index.
#[derive(Default)]
struct Classified<'a> {
    matches: Vec<(ObjectKey, PinnedObjectId, Vec<&'a MapEntry>)>,
    ineligible: Vec<(ObjectKey, AttributionLoss)>,
    unexamined: BTreeSet<ObjectKey>,
    /// Examined keys whose ranges still need the `map_files` proof.
    examined_pending: Vec<(ObjectKey, Vec<&'a MapEntry>)>,
}

impl Classified<'_> {
    /// The ranges of pending examined keys that need a stat, for an
    /// unpinned stat.
    fn pending_ranges(&self, index: &KnownKeyIndex) -> Vec<(u64, u64)> {
        self.examined_pending
            .iter()
            .filter(|(key, _)| !index.key_is_identity(*key))
            .flat_map(|(_, group)| group.iter().map(|entry| (entry.start, entry.end)))
            .collect()
    }

    /// Settle the pending examined keys against `mapped`: a key whose
    /// every caller range ([`is_caller_range`]: its groups hold no other)
    /// stats to an identity a deep scan examined is examined;
    /// a key with a range that is no longer one mapping
    /// ([`RANGE_NOT_MAPPED`]) is returned (its mapping changed since the
    /// maps read: not a coverage gap); any other becomes unexamined.
    fn settle_examined(
        &mut self,
        index: &KnownKeyIndex,
        mapped: &MappedIdentities,
    ) -> BTreeSet<ObjectKey> {
        let mut changed = BTreeSet::new();
        for (key, group) in std::mem::take(&mut self.examined_pending) {
            let proven = index.key_is_identity(key)
                || index.examined_identities(key).is_some_and(|files| {
                    group
                        .iter()
                        .all(|entry| match mapped.get(&(entry.start, entry.end)) {
                            Some(RangeProof::MapFiles(identity)) => files.contains(identity),
                            Some(RangeProof::Kernel(slot)) => index
                                .examined_slots
                                .get(&key)
                                .is_some_and(|slots| slots.contains(slot)),
                            _ => false,
                        })
                });
            if proven {
                continue;
            }
            if group.iter().any(|entry| {
                matches!(
                    mapped.get(&(entry.start, entry.end)),
                    Some(RangeProof::NotMapped)
                )
            }) {
                changed.insert(key);
            } else {
                self.unexamined.insert(key);
            }
        }
        changed
    }

    /// Whether any pending examined range read [`RANGE_NOT_MAPPED`].
    fn pending_changed(&self, mapped: &MappedIdentities) -> bool {
        self.examined_pending.iter().any(|(_, group)| {
            group.iter().any(|entry| {
                matches!(
                    mapped.get(&(entry.start, entry.end)),
                    Some(RangeProof::NotMapped)
                )
            })
        })
    }
}

fn classify_snapshot<'a>(index: &KnownKeyIndex, entries: &'a [MapEntry]) -> Classified<'a> {
    let mut classified = Classified::default();
    for (key, group) in provider_groups(entries) {
        match index.classify(key) {
            KeyClass::Match(object) => classified.matches.push((key, object, group)),
            KeyClass::Ineligible(loss) => classified.ineligible.push((key, loss)),
            KeyClass::Examined => classified.examined_pending.push((key, group)),
            KeyClass::Unexamined => {
                classified.unexamined.insert(key);
            }
        }
    }
    classified
}

/// Whether every range of a matched group (its caller ranges: see
/// [`is_caller_range`]) is the held object's file. `overlay` marks a key
/// that needs the kernel proof: agreeing userspace identity still refuses
/// with the named loss (a stale overlay mapping keeps the fresh upper
/// `(dev, ino)`), and so does a ladder refusal marker.
fn prove_match(
    expected: FileIdentity,
    slots: Option<&BTreeSet<Slot>>,
    group: &[&MapEntry],
    mapped: &MappedIdentities,
    overlay: bool,
) -> Result<(), (AttributionLoss, String)> {
    for entry in group {
        match mapped.get(&(entry.start, entry.end)) {
            Some(RangeProof::MapFiles(identity)) if *identity == expected => {
                if overlay {
                    return Err((
                        AttributionLoss::OverlayKernelUnavailable,
                        format!(
                            "the range {:x}-{:x} matches the pinned object by userspace \
                             identity, but the key needs the kernel proof (overlayfs or an \
                             unproven filesystem): no userspace fallback",
                            entry.start, entry.end
                        ),
                    ));
                }
            }
            Some(RangeProof::Kernel(slot)) if slots.is_some_and(|slots| slots.contains(slot)) => {}
            Some(RangeProof::MapFiles(identity)) => {
                return Err((
                    AttributionLoss::IdentityMismatch,
                    format!(
                        "the range {:x}-{:x} maps another file (st_dev {} st_ino {}, the \
                         pinned object is st_dev {} st_ino {}): a maps key collision",
                        entry.start,
                        entry.end,
                        identity.dev,
                        identity.ino,
                        expected.dev,
                        expected.ino
                    ),
                ));
            }
            Some(RangeProof::NotMapped) => {
                return Err((
                    AttributionLoss::MappingChanged,
                    format!(
                        "the range {:x}-{:x} was no longer one mapping when its map_files \
                         entry was read",
                        entry.start, entry.end
                    ),
                ));
            }
            Some(RangeProof::Kernel(_)) | Some(RangeProof::KernelNone) => {
                return Err((
                    AttributionLoss::IdentityMismatch,
                    format!(
                        "the range {:x}-{:x} does not prove the held object's anchor",
                        entry.start, entry.end
                    ),
                ));
            }
            Some(RangeProof::Unavailable(error)) => {
                return Err((
                    AttributionLoss::MapFilesUnavailable,
                    format!(
                        "the map_files identity of {:x}-{:x} could not be read: {error}",
                        entry.start, entry.end
                    ),
                ));
            }
            Some(RangeProof::OverlayRefused) => {
                return Err((
                    AttributionLoss::OverlayKernelUnavailable,
                    format!(
                        "the range {:x}-{:x} needs the kernel proof (overlayfs or an \
                         unproven filesystem) and no kernel proof covered it",
                        entry.start, entry.end
                    ),
                ));
            }
            // The private witness session proved this range is the held
            // file in the kernel: joins like a sweep kernel proof.
            Some(RangeProof::Witnessed) => {}
            None => {
                return Err((
                    AttributionLoss::MapFilesUnavailable,
                    format!(
                        "the map_files identity of {:x}-{:x} was not read",
                        entry.start, entry.end
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn key_detail(key: ObjectKey) -> String {
    format!(
        "device {}:{} inode {}",
        key.device.major, key.device.minor, key.inode
    )
}

/// Whether `attribute_one` enforces the pre-work collection budget
/// gate. The serial executor confirms inside the call, so a stop means
/// the pid was never examined. The sharded driver confirms first and
/// replays the finished probe after, so its replays must classify on
/// merits: gating a replay would discard finished confirmations (and
/// cancelled/refused causes) as budget losses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributeGate {
    /// Gate before the probe runs; a stop files exactly one named
    /// `Budget` loss and runs nothing.
    PreWork,
    /// Classify the probe's finished answers; never consult the hook.
    Replay,
}

/// The stopped-before-work reason, shared by the serial gate and the
/// sharded admission gates so one pid reads the same everywhere.
const UNREACHED_PID_REASON: &str =
    "the pass collection budget stopped before its mappings were examined";

/// One pid the pass never reached: exactly one named `Budget` loss, no
/// member, no unexamined keys (nothing was examined at all).
pub(crate) fn note_unreached_pid(out: &mut SweepAttribution, pid: u32) {
    let mut seen = BTreeSet::new();
    out.note_loss(
        pid,
        AttributionLoss::Budget,
        UNREACHED_PID_REASON.into(),
        &mut seen,
    );
}

/// The stopped-before-work confirmation the sharded admission gates
/// replay: the Lost branch files the named `Budget` loss (plus honest
/// unexamined keys from the phase-1 snapshot, which the serial gate
/// never classifies).
pub(crate) fn unreached_confirmation() -> Confirmation {
    Confirmation::Lost(AttributionLoss::Budget, UNREACHED_PID_REASON.into())
}

/// Attribute every unselected, swept process to this pass's pinned
/// objects. `sweep` is the phase-1 snapshot per pid (`unavailable` pids
/// carry an empty one); `selected` pids were deep-scanned and are never
/// attributed here.
pub(crate) fn attribute_unselected(
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    probe: &mut dyn MemberProbe,
    budget: &mut CaptureWorkBudget,
) -> SweepAttribution {
    let mut out = SweepAttribution::default();
    let prove = index.map_files_keys();
    for (pid, phase_one) in sweep {
        // No loop-level budget break: `attribute_one` accounts every
        // pid it cannot reach as a named budget loss, so a stopped
        // budget never leaves an uncounted tail behind it.
        attribute_one(
            &mut out,
            *pid,
            phase_one,
            unavailable,
            selected,
            index,
            &prove,
            probe,
            budget,
            AttributeGate::PreWork,
        );
    }
    out
}

/// What the pinned-member entry did: attribution ran (read members
/// and losses from the attribution), or nothing ran because no
/// executable range names the pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinnedMemberOutcome {
    Attributed,
    PathAbsent,
}

/// One member's attribution against one required object named by its
/// retained manifest pin (demand path): selects candidate keys from
/// the pid's own phase-1 snapshot — executable caller ranges whose
/// usable path equals the pin's path or whose maps key equals the
/// pin's retained key — builds the single-object [`KnownKeyIndex`]
/// over them, and runs [`attribute_one`] with empty
/// selected/unavailable sets and `prove` exactly those keys.
///
/// Selection is not proof: every candidate still passes the
/// confirmation re-read and `prove_match` against the retained fd's
/// identity (or the same identity-key shortcut the pass takes), so a
/// wrong candidate only costs proof work. The path disjunct covers
/// filesystems where the mapped device differs from the pin's
/// (btrfs); the key disjunct covers lexically different spellings of
/// the same file (symlinks). Both use the codebase's own comparators
/// ([`target_paths_equal`], [`ObjectKey`] equality).
///
/// No candidate key means the provider is absent from the fresh
/// snapshot: nothing is probed, nothing is filed, and the caller maps
/// [`PinnedMemberOutcome::PathAbsent`] to its unloaded vocabulary.
/// The budget gate is [`AttributeGate::PreWork`]: a collection stop
/// files one named `Budget` loss and runs nothing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_pinned_member(
    out: &mut SweepAttribution,
    pid: u32,
    phase_one: &[MapEntry],
    object: PinnedObjectId,
    pin_path: &str,
    pin_key: ObjectKey,
    checks: &dyn ObjectChecks,
    probe: &mut dyn MemberProbe,
    budget: &mut CaptureWorkBudget,
) -> PinnedMemberOutcome {
    let mut candidates = BTreeSet::new();
    for entry in phase_one.iter().filter(|entry| is_caller_range(entry)) {
        let path_hit = entry
            .raw_path
            .as_deref()
            .is_some_and(|raw| match mapped_path(raw) {
                MappedPath::Usable(path) => path
                    .to_str()
                    .is_some_and(|path| target_paths_equal(path, pin_path)),
                MappedPath::Unusable { .. } => false,
            });
        if path_hit || ObjectKey::of(entry) == pin_key {
            candidates.insert(ObjectKey::of(entry));
        }
    }
    if candidates.is_empty() {
        return PinnedMemberOutcome::PathAbsent;
    }
    let index = KnownKeyIndex::single_object(candidates.iter().copied(), object, checks);
    attribute_one(
        out,
        pid,
        phase_one,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index,
        &candidates,
        probe,
        budget,
        AttributeGate::PreWork,
    );
    PinnedMemberOutcome::Attributed
}

/// One swept pid's attribution: [`attribute_unselected`]'s loop body. Its
/// only inputs beyond the pid's own phase-1 snapshot and the pass's index
/// are the probe's answers and the budget, so the sharded confirmation
/// (C7 A5) can run it once against a shard's recorded reads and again,
/// in pid order, against the capture budget. The [`AttributeGate`]
/// decides whether a collection stop short-circuits the probe (pre-work)
/// or the probe's finished answers classify on merits (replay).
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_one(
    out: &mut SweepAttribution,
    pid: u32,
    phase_one: &[MapEntry],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    prove: &BTreeSet<ObjectKey>,
    probe: &mut dyn MemberProbe,
    budget: &mut CaptureWorkBudget,
    gate: AttributeGate,
) {
    if selected.contains(&pid) {
        return;
    }
    if unavailable.contains(&pid) {
        out.unavailable += 1;
        return;
    }
    if matches!(gate, AttributeGate::PreWork)
        && budget.has_collection_work()
        && !budget.poll_collection(phase_one.len() as u64 + 1)
    {
        // The pass stopped before this pid's turn: count it as a named
        // budget loss (its phase-1 snapshot was never examined), never
        // let it fall into the implicit examined-clean bucket a reached
        // pid with no matches lands in.
        note_unreached_pid(out, pid);
        return;
    }
    let mut seen = BTreeSet::new();
    let mut first = classify_snapshot(index, phase_one);
    // Ineligible known keys are attribution losses either way: the
    // process maps a provider object it cannot be attributed to.
    let note_ineligible = |out: &mut SweepAttribution,
                           seen: &mut BTreeSet<AttributionLoss>,
                           ineligible: &[(ObjectKey, AttributionLoss)]| {
        for (key, loss) in ineligible {
            out.note_loss(
                pid,
                *loss,
                format!(
                    "maps a known provider object ({}) that cannot be matched: {}",
                    key_detail(*key),
                    loss.label()
                ),
                seen,
            );
        }
    };
    // Usable phase-1 matches decide whether a confirmation is worth a
    // read. Without one, the phase-1 facts are the verdict: an unusable
    // (deleted) known mapping and any ineligible known key are named
    // losses, and unexamined keys are counted.
    let unusable: Vec<(ObjectKey, AttributionLoss)> = first
        .matches
        .iter()
        .filter_map(|(key, _, group)| usable_path(group).err().map(|loss| (*key, loss)))
        .collect();
    // No pin is needed to prove examined keys: a range that does not
    // stat to an examined identity only counts as unexamined. But a
    // range that is no longer one mapping means the snapshot is stale
    // (an unload, a remap or an exit since the sweep): only a re-read
    // can say which, so such a pid is confirmed like a match.
    let mut mapped = MappedIdentities::new();
    if unusable.len() == first.matches.len() {
        let ranges = first.pending_ranges(index);
        if !ranges.is_empty() {
            mapped = probe.stat_ranges(pid, &ranges, budget);
        }
    }
    if unusable.len() == first.matches.len() && !first.pending_changed(&mapped) {
        // A replayed failure still files: without this drain a Failed
        // confirmation carried for an Idle snapshot (e.g., a stopped
        // pid's admission refusal) would vanish as examined-clean.
        if let Some((loss, detail)) = probe.take_ready_loss() {
            out.note_loss(pid, loss, detail, &mut seen);
        }
        for (key, loss) in &unusable {
            out.note_loss(
                pid,
                *loss,
                format!(
                    "the mapping of {} is unusable for matching: {}",
                    key_detail(*key),
                    loss.label()
                ),
                &mut seen,
            );
        }
        note_ineligible(out, &mut seen, &first.ineligible);
        first.settle_examined(index, &mapped);
        out.note_unexamined(pid, &first.unexamined);
        return;
    }
    out.probed += 1;
    let read = match probe.confirm(pid, prove, budget) {
        Confirmation::Confirmed(read) => read,
        Confirmation::Exited => {
            out.exited.insert(pid);
            return;
        }
        Confirmation::Lost(loss, detail) => {
            out.note_loss(pid, loss, detail, &mut seen);
            // Nothing was proven: pending examined keys are unexamined.
            first.settle_examined(index, &MappedIdentities::new());
            out.note_unexamined(pid, &first.unexamined);
            return;
        }
    };
    let mut confirmed = classify_snapshot(index, &read.entries);
    for key in confirmed.settle_examined(index, &read.mapped) {
        out.note_loss(
            pid,
            AttributionLoss::MappingChanged,
            format!(
                "a confirmed range of {} was no longer one mapping when its map_files \
                 entry was read",
                key_detail(key)
            ),
            &mut seen,
        );
    }
    note_ineligible(out, &mut seen, &confirmed.ineligible);
    let mut objects = Vec::new();
    for (key, object, group) in &confirmed.matches {
        let proven = match index.match_identity(*key) {
            Some(_) if index.key_is_identity(*key) => Ok(()),
            Some(expected) => prove_match(
                expected,
                index.match_slots.get(key),
                group,
                &read.mapped,
                index.is_overlay_key(*key),
            ),
            None => Err((
                AttributionLoss::KeyRejected,
                "the key lost its proof".into(),
            )),
        };
        if let Err((loss, detail)) = proven {
            out.note_loss(
                pid,
                loss,
                format!("{}: {detail}", key_detail(*key)),
                &mut seen,
            );
            continue;
        }
        match usable_path(group) {
            Ok(path) => objects.push(MatchedObject {
                key: *key,
                object: *object,
                path,
                double_loaded: duplicate_exec_coverage(group),
            }),
            Err(loss) => out.note_loss(
                pid,
                loss,
                format!(
                    "the confirmed mapping of {} is unusable for matching: {}",
                    key_detail(*key),
                    loss.label()
                ),
                &mut seen,
            ),
        }
    }
    out.note_unexamined(pid, &confirmed.unexamined);
    if objects.is_empty() {
        // Unloaded before the confirmation (no loss), or every known
        // mapping was unusable (already counted above).
        return;
    }
    out.members.push(SweptMember {
        pid,
        start_time: read.start_time,
        exe: read.exe,
        objects,
        unexamined: confirmed.unexamined.len(),
    });
}

/// The first snapshot decides preparation only; fresh confirmation maps
/// remain the sole source of a matched caller's facts.
pub(crate) enum PreparationKind {
    Settled,
    Idle(Vec<(u64, u64)>),
    Confirm,
}

pub(crate) fn preparation_kind(
    pid: u32,
    phase_one: &[MapEntry],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
) -> PreparationKind {
    if selected.contains(&pid) || unavailable.contains(&pid) {
        return PreparationKind::Settled;
    }
    let first = classify_snapshot(index, phase_one);
    if first
        .matches
        .iter()
        .any(|(_, _, group)| usable_path(group).is_ok())
    {
        PreparationKind::Confirm
    } else {
        let ranges = first.pending_ranges(index);
        if ranges.is_empty() {
            PreparationKind::Settled
        } else {
            PreparationKind::Idle(ranges)
        }
    }
}

pub(crate) fn idle_needs_promotion(
    index: &KnownKeyIndex,
    phase_one: &[MapEntry],
    mapped: &MappedIdentities,
) -> bool {
    classify_snapshot(index, phase_one).pending_changed(mapped)
}

/// Recheck every matched object once, after every confirmation read: a
/// changed (or unverifiable) object drops its sweep attributions, and a
/// member left with none becomes an `object_changed` loss. Returns the
/// dropped objects with the reason, for their gaps.
pub(crate) fn retain_unchanged(
    attribution: &mut SweepAttribution,
    checks: &dyn ObjectChecks,
) -> Vec<(PinnedObjectId, String)> {
    let objects: BTreeSet<PinnedObjectId> = attribution
        .members
        .iter()
        .flat_map(|member| member.objects.iter().map(|object| object.object))
        .collect();
    let mut dropped = Vec::new();
    for object in objects {
        match checks.unchanged(object) {
            Ok(true) => {}
            Ok(false) => dropped.push((
                object,
                "the pinned object changed after the confirmation reads".to_string(),
            )),
            Err(error) => dropped.push((
                object,
                format!("the pinned object could not be rechecked: {error}"),
            )),
        }
    }
    if dropped.is_empty() {
        return dropped;
    }
    let gone: BTreeSet<PinnedObjectId> = dropped.iter().map(|(object, _)| *object).collect();
    let members = std::mem::take(&mut attribution.members);
    for mut member in members {
        let before = member.objects.len();
        member
            .objects
            .retain(|object| !gone.contains(&object.object));
        if member.objects.len() < before {
            let mut seen: BTreeSet<AttributionLoss> = attribution
                .member_losses
                .get(&member.pid)
                .map(|(loss, _)| *loss)
                .into_iter()
                .collect();
            attribution.note_loss(
                member.pid,
                AttributionLoss::ObjectChanged,
                "a matched provider object changed after its confirmation".into(),
                &mut seen,
            );
        }
        if !member.objects.is_empty() {
            attribution.members.push(member);
        }
    }
    dropped
}

/// Whether `entry` is a range that makes its process a caller of the
/// object at its key, and so the only kind of range a key must prove
/// (owner ruling A6, 2026-10-05: exec-only proof ranges): a file-backed
/// provider-candidate mapping with the `x` permission. A key's
/// non-executable ranges are neither proved nor counted — not for a
/// matched key (attribution), not for an examined key (coverage) — so a
/// process mapping a provider only without `x` is not its caller, and a
/// maps-key collision on a data range cannot cost an edge whose executable
/// ranges are the held file.
///
/// This is the one rule for which ranges a key brings: phase-1 and
/// confirmed classification ([`provider_groups`]) and the confirmation's
/// proof reads ([`proof_ranges`]) both use it, and any other identity
/// backend must take its range set from the same place (I7).
pub(crate) fn is_caller_range(entry: &MapEntry) -> bool {
    is_provider_mapping(entry) && entry.permissions[2] == b'x'
}

/// The caller ranges ([`is_caller_range`]) of one snapshot by key, each key
/// once, with its entries in maps order (for the proof, double-load
/// evidence and the path). A key with no caller range has no group.
fn provider_groups(entries: &[MapEntry]) -> BTreeMap<ObjectKey, Vec<&MapEntry>> {
    let mut groups: BTreeMap<ObjectKey, Vec<&MapEntry>> = BTreeMap::new();
    for entry in entries.iter().filter(|entry| is_caller_range(entry)) {
        groups.entry(ObjectKey::of(entry)).or_default().push(entry);
    }
    groups
}

/// The ranges whose `map_files` identity a confirmation reads: every
/// caller range ([`is_caller_range`]) under a key in `prove`, each once,
/// in maps order (the order the work budget is charged in).
pub(crate) fn proof_ranges(entries: &[MapEntry], prove: &BTreeSet<ObjectKey>) -> Vec<(u64, u64)> {
    let mut seen = BTreeSet::new();
    entries
        .iter()
        .filter(|entry| is_caller_range(entry) && prove.contains(&ObjectKey::of(entry)))
        .map(|entry| (entry.start, entry.end))
        .filter(|range| seen.insert(*range))
        .collect()
}

/// Whether a group's pathname can attribute: every caller range of the
/// object must carry a usable path. `Err(DeletedMapping)` for ` (deleted)`,
/// `Err(KeyRejected)` for any other unusable spelling.
fn usable_path(group: &[&MapEntry]) -> Result<String, AttributionLoss> {
    let mut path = None;
    for entry in group {
        let Some(raw) = entry.raw_path.as_deref() else {
            return Err(AttributionLoss::KeyRejected);
        };
        match mapped_path(raw) {
            MappedPath::Usable(usable) => {
                path.get_or_insert_with(|| usable.display().to_string());
            }
            MappedPath::Unusable { reason } if reason == "deleted mapping" => {
                return Err(AttributionLoss::DeletedMapping);
            }
            MappedPath::Unusable { .. } => return Err(AttributionLoss::KeyRejected),
        }
    }
    path.ok_or(AttributionLoss::KeyRejected)
}

/// Whether a maps-read refusal is a capture ceiling or deadline (a
/// `budget` loss) rather than an unreadable process.
pub(crate) fn budget_refusal(reason: &str) -> bool {
    [
        IO_CEILING_REASON,
        WORK_CEILING_REASON,
        SCAN_DEADLINE_REASON,
        SCAN_CLOCK_REASON,
        MAPS_CEILING_REASON,
        MAPS_ENTRY_CEILING_REASON,
    ]
    .contains(&reason)
}

/// Conservative FD allowance for one collection's attribution stage. The
/// boundaries depend on this policy, never on actual executor concurrency.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SegmentPolicy {
    pub headroom: usize,
    pub workers: usize,
    pub retained: usize,
    pub max_ranges: usize,
}

const FD_RESERVE: usize = 64;
const IMMEDIATE_FDS: usize = 3;
pub(crate) const FD_RESOURCE_REASON: &str = "confirmation file-descriptor headroom is unavailable";
pub(crate) const FD_CENSUS_REASON: &str = "identity file-descriptor census is unavailable";
const FD_CENSUS_ENTRIES: usize = 65_536;
/// Per-census wall budget in milliseconds, kept per pass and never
/// raised: a host scheduling stall past it reports
/// [`CensusError::Timeout`] (retryable next pass), never pressure.
/// Pinned by `d3b_census_budget_stays_ten_milliseconds`.
pub(crate) const FD_CENSUS_BUDGET_MS: u64 = 10;

/// Why one strict FD census failed. A scheduling stall past the
/// per-pass budget is retryable; every other failure fails closed.
/// Both render as [`FD_CENSUS_REASON`] through the legacy `String`
/// API, so existing refusal text is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CensusError {
    /// The census overran [`FD_CENSUS_BUDGET_MS`] (host scheduling
    /// stall, not FD exhaustion): refuse one query, retry next pass.
    Timeout,
    /// Entry, cap or syscall failure: fail closed.
    Unavailable(String),
}

impl std::fmt::Display for CensusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str(FD_CENSUS_REASON),
            Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

#[cfg(test)]
thread_local! {
    static CENSUS_CALLS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn count_censuses_for_test<R>(body: impl FnOnce() -> R) -> (R, usize) {
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CENSUS_CALLS.set(self.0);
        }
    }
    let restore = Restore(CENSUS_CALLS.replace(Some(0)));
    let result = body();
    let count = CENSUS_CALLS.get().expect("census counter is scoped");
    drop(restore);
    (result, count)
}

#[cfg(test)]
fn record_census_for_test() {
    CENSUS_CALLS.set(CENSUS_CALLS.get().map(|count| count + 1));
}

/// A partial count never becomes an allowance. `within` also represents a
/// unavailable clock or expired enclosing budget in injected callers.
/// A `within` failure is a [`CensusError::Timeout`]; every other failure
/// is [`CensusError::Unavailable`].
fn census_allowance_typed<E>(
    soft: usize,
    mut entries: impl Iterator<Item = Result<(), E>>,
    max_entries: usize,
    mut within: impl FnMut() -> bool,
) -> Result<usize, CensusError> {
    let mut count = 0usize;
    while count < max_entries {
        if !within() {
            return Err(CensusError::Timeout);
        }
        let entry = entries.next();
        if !within() {
            return Err(CensusError::Timeout);
        }
        match entry {
            None => {
                drop(entries);
                let open = count
                    .checked_sub(1)
                    .ok_or_else(|| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
                return Ok(soft.saturating_sub(open).saturating_sub(FD_RESERVE));
            }
            Some(Err(_)) => return Err(CensusError::Unavailable(FD_CENSUS_REASON.into())),
            Some(Ok(())) => count += 1,
        }
    }
    Err(CensusError::Unavailable(FD_CENSUS_REASON.into()))
}

/// A partial count never becomes an allowance. `within` also represents a
/// unavailable clock or expired enclosing budget in injected callers.
/// Legacy `String` rendering of [`census_allowance_typed`], kept for
/// the refusal-text compatibility test.
#[cfg(test)]
fn census_allowance<E>(
    soft: usize,
    entries: impl Iterator<Item = Result<(), E>>,
    max_entries: usize,
    within: impl FnMut() -> bool,
) -> Result<usize, String> {
    census_allowance_typed(soft, entries, max_entries, within).map_err(|err| err.to_string())
}

impl SegmentPolicy {
    /// Strict opt-in census, bounded cooperatively by time and entry count.
    /// All current FDs, including an offered File, count here. The directory
    /// closes before returning; only its own one descriptor is removed.
    /// A budget overrun is [`CensusError::Timeout`] (retryable); every
    /// other failure is [`CensusError::Unavailable`] (fail closed).
    pub(crate) fn try_snapshot_typed(
        max_workers: usize,
        candidates: usize,
    ) -> Result<Self, CensusError> {
        #[cfg(test)]
        record_census_for_test();
        let started = std::time::Instant::now();
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: getrlimit initializes the writable limit on success.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
            return Err(CensusError::Unavailable(FD_CENSUS_REASON.into()));
        }
        // SAFETY: the successful getrlimit initialized limit.
        let soft = usize::try_from(unsafe { limit.assume_init() }.rlim_cur)
            .map_err(|_| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
        let census = std::fs::read_dir("/proc/self/fd")
            .map_err(|_| CensusError::Unavailable(FD_CENSUS_REASON.into()))?;
        let headroom = census_allowance_typed(
            soft,
            census.map(|entry| entry.map(|_| ())),
            FD_CENSUS_ENTRIES,
            || {
                std::time::Instant::now()
                    .checked_duration_since(started)
                    .is_some_and(|elapsed| {
                        elapsed <= std::time::Duration::from_millis(FD_CENSUS_BUDGET_MS)
                    })
            },
        )?;
        Ok(Self::from_headroom(headroom, max_workers, candidates))
    }

    /// Legacy `String` rendering of [`Self::try_snapshot_typed`]: every
    /// failure reads [`FD_CENSUS_REASON`]. Callers that retry timeouts
    /// use the typed form.
    pub(crate) fn try_snapshot(max_workers: usize, candidates: usize) -> Result<Self, String> {
        Self::try_snapshot_typed(max_workers, candidates).map_err(|err| err.to_string())
    }

    pub(crate) fn from_headroom(headroom: usize, max_workers: usize, candidates: usize) -> Self {
        let workers = (headroom.saturating_sub(IMMEDIATE_FDS) / 3)
            .min(max_workers.min(crate::discovery::sweep_shards::MAX_SHARD_THREADS))
            .min(candidates);
        let retained = if workers == 0 {
            0
        } else {
            headroom
                .saturating_sub(IMMEDIATE_FDS + 2 * workers)
                .min(candidates)
        };
        Self {
            headroom,
            workers,
            retained,
            max_ranges: crate::discovery::scan::MapsReadLimits::LIVE.max_entries,
        }
    }

    /// The confirmation policy when the fd census fails is the bounded
    /// immediate `(3, 0, 0)` shape (see the `identity_confirmation_policy`
    /// fallback arm and `snapshot`'s failure arm): unknown headroom
    /// forbids parallelism, and the witness is consulted per pid inside
    /// the immediate path itself, so proof never depends on segments.
    pub(crate) fn fallback_proving() -> Self {
        Self::from_headroom(3, 0, 0)
    }

    /// Census is taken at the quiescent attribution boundary. The census
    /// directory counts itself; it is closed before that one FD is removed.
    pub(crate) fn snapshot(max_workers: usize, candidates: usize) -> Self {
        #[cfg(test)]
        record_census_for_test();
        fn allowance() -> Option<usize> {
            let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
            // SAFETY: getrlimit initializes the writable limit on success.
            if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
                return None;
            }
            // SAFETY: the successful getrlimit above initialized limit.
            let soft = usize::try_from(unsafe { limit.assume_init() }.rlim_cur).ok()?;
            let mut census = std::fs::read_dir("/proc/self/fd").ok()?;
            let mut count = 0usize;
            for entry in census.by_ref() {
                entry.ok()?;
                count = count.checked_add(1)?;
            }
            drop(census);
            let open = count.checked_sub(1)?;
            Some(
                soft.checked_sub(open)
                    .and_then(|left| left.checked_sub(FD_RESERVE))
                    .unwrap_or(0),
            )
        }
        match allowance() {
            Some(headroom) => Self::from_headroom(headroom, max_workers, candidates),
            // An unknown census authorizes one bounded immediate operation,
            // whose real open failures remain fail-closed. Never a batch.
            None => Self::from_headroom(IMMEDIATE_FDS, 0, candidates),
        }
    }

    fn reserved(self) -> usize {
        usize::from(self.headroom >= IMMEDIATE_FDS) * IMMEDIATE_FDS
            + self.retained
            + 2 * self.workers
    }
}

#[derive(Debug, Clone, Copy)]
enum LeaseClass {
    Retained,
    Worker,
    ImmediatePin,
    ImmediateIo,
}

#[derive(Debug, Default)]
struct ReservationState {
    policy: SegmentPolicy,
    used: [usize; 4],
    peak: [usize; 4],
    peak_total: usize,
    examined: usize,
    peak_examined: usize,
    examined_limit: usize,
    census_complete: bool,
    peak_allowance: usize,
}

/// All speculative pins, accepted pins, rereads and phase-D operations use
/// this same physical owner; work-budget shadows never clone its allowance.
#[derive(Clone)]
pub(crate) struct ReservationOwner {
    state: Arc<Mutex<ReservationState>>,
}

impl ReservationOwner {
    pub(crate) fn new(policy: SegmentPolicy) -> Self {
        assert!(policy.reserved() <= policy.headroom);
        Self {
            state: Arc::new(Mutex::new(ReservationState {
                policy,
                peak_allowance: policy.reserved(),
                ..ReservationState::default()
            })),
        }
    }

    /// The deep-scan phase reserves custody without starting confirmation
    /// workers. Its immediate envelope remains available for scan I/O.
    pub(crate) fn for_examined(policy: SegmentPolicy, cap: usize) -> Self {
        assert_eq!((policy.workers, policy.retained), (0, 0));
        let owner = Self::new(policy);
        let mut state = owner.state.lock().unwrap();
        state.examined_limit = cap.min(policy.headroom.saturating_sub(policy.reserved()));
        state.peak_allowance = policy.reserved() + state.examined_limit;
        drop(state);
        owner
    }

    pub(crate) fn examined_capacity(&self) -> usize {
        let state = self.state.lock().unwrap();
        if state.census_complete {
            0
        } else {
            state.examined_limit
        }
    }

    pub(crate) fn examined(&self) -> Result<FdLease, String> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.census_complete || state.examined >= state.examined_limit {
            return Err(FD_RESOURCE_REASON.into());
        }
        state.examined += 1;
        state.peak_examined = state.peak_examined.max(state.examined);
        state.peak_total = state
            .peak_total
            .max(state.examined + state.used.iter().sum::<usize>());
        drop(state);
        Ok(FdLease {
            owner: self.clone(),
            cell: 4,
            count: 1,
            immediate_io: false,
        })
    }

    /// The new census already counts all live custody, admitted and session
    /// FDs. Only additional confirmation handles spend its new allowance.
    /// No active worker/pin may cross this phase boundary.
    pub(crate) fn reconcile(&self, policy: SegmentPolicy) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.census_complete || state.used != [0; 4] || policy.reserved() > policy.headroom {
            return Err("identity FD census requires a quiescent collection boundary".into());
        }
        let allowance = policy
            .reserved()
            .checked_add(state.examined)
            .ok_or_else(|| FD_RESOURCE_REASON.to_string())?;
        state.policy = policy;
        state.census_complete = true;
        state.peak_allowance = state.peak_allowance.max(allowance);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn examined_for_test(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap();
        (state.examined, state.peak_examined)
    }

    fn reserve(&self, class: LeaseClass, count: usize) -> Result<FdLease, String> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let policy = state.policy;
        let (cell, limit) = match class {
            LeaseClass::Retained => (0, policy.retained),
            LeaseClass::Worker => (1, 2 * policy.workers),
            LeaseClass::ImmediatePin => (2, usize::from(policy.headroom >= IMMEDIATE_FDS)),
            LeaseClass::ImmediateIo => (3, usize::from(policy.headroom >= IMMEDIATE_FDS) * 2),
        };
        let next = state.used[cell]
            .checked_add(count)
            .filter(|next| *next <= limit)
            .ok_or_else(|| FD_RESOURCE_REASON.to_string())?;
        state.used[cell] = next;
        state.peak[cell] = state.peak[cell].max(next);
        let total = state.examined + state.used.iter().sum::<usize>();
        state.peak_total = state.peak_total.max(total);
        let custody = if state.census_complete {
            state.examined
        } else {
            state.examined_limit
        };
        assert!(total <= policy.reserved() + custody);
        drop(state);
        Ok(FdLease {
            owner: self.clone(),
            cell,
            count,
            immediate_io: matches!(class, LeaseClass::ImmediateIo),
        })
    }

    pub(crate) fn batch(&self) -> IoResources {
        IoResources {
            owner: self.clone(),
            immediate: false,
        }
    }
    pub(crate) fn immediate(&self) -> IoResources {
        IoResources {
            owner: self.clone(),
            immediate: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn state_for_test(&self) -> ([usize; 4], [usize; 4], usize, usize) {
        let state = self.state.lock().unwrap();
        (
            state.used,
            state.peak,
            state.peak_total,
            state.peak_allowance,
        )
    }
}

/// A lease has no handle itself. Its actual owner drops the handle first.
pub(crate) struct FdLease {
    owner: ReservationOwner,
    cell: usize,
    count: usize,
    immediate_io: bool,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ProofPools<'p> {
    pub batch: Option<&'p ProofStatPool>,
    pub immediate: Option<&'p ProofStatPool>,
}

impl<'p> ProofPools<'p> {
    fn for_lease(self, lease: Option<&FdLease>) -> Option<&'p ProofStatPool> {
        if lease.is_some_and(|lease| lease.immediate_io) {
            self.immediate
        } else {
            self.batch
        }
    }
}

impl Drop for FdLease {
    fn drop(&mut self) {
        let mut state = self
            .owner
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let cell = if self.cell == 4 {
            &mut state.examined
        } else {
            &mut state.used[self.cell]
        };
        *cell = cell
            .checked_sub(self.count)
            .expect("a physical lease is returned once");
    }
}

#[derive(Clone)]
pub(crate) struct IoResources {
    owner: ReservationOwner,
    immediate: bool,
}

impl IoResources {
    pub(crate) fn same_owner(&self, owner: &ReservationOwner) -> bool {
        Arc::ptr_eq(&self.owner.state, &owner.state)
    }
    pub(crate) fn pin(&self) -> Result<FdLease, String> {
        self.owner.reserve(
            if self.immediate {
                LeaseClass::ImmediatePin
            } else {
                LeaseClass::Retained
            },
            1,
        )
    }
    pub(crate) fn transient(&self) -> Result<FdLease, String> {
        self.owner.reserve(
            if self.immediate {
                LeaseClass::ImmediateIo
            } else {
                LeaseClass::Worker
            },
            2,
        )
    }
}

/// Declaration order closes the real pin before its reservation returns.
pub(crate) struct ReservedPin<P> {
    pub pin: P,
    pub _lease: Option<FdLease>,
}

/// An owned preparation has no references into its maps vector. It can move
/// between workers and the caller while retaining the original live pin.
pub(crate) struct PreparedConfirmation<P> {
    pub pin: ReservedPin<P>,
    pub before: ExeIdentity,
    pub entries: Vec<MapEntry>,
    pub ranges: Vec<(u64, u64)>,
    /// The validated survivor for a zombie-leader confirm, minted by
    /// `mint_member` and moved here after the reads. Scoped to this one
    /// confirm phase: the finish consumes it, so it always drops before
    /// any census boundary.
    pub member: Option<RetainedGroupMember>,
}

/// The OS operations one confirmation needs, behind a seam so the
/// decision order is unit-testable.
pub(crate) trait ConfirmIo {
    type Pin;
    /// Borrow the original retained pin for a per-PID iterator. A missing
    /// pidfd requires userspace; never reopen one from a numeric PID.
    fn borrowed_pidfd<'a>(&self, _pin: &'a Self::Pin) -> Option<std::os::fd::BorrowedFd<'a>> {
        None
    }
    /// The `map_files` identity of `[start, end)` in `pid`; `Err` equal to
    /// [`RANGE_NOT_MAPPED`] when no mapping (or no process) is there now.
    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<FileIdentity, String>;
    /// [`Self::mapped_file`] of every range, in order (one result per
    /// range). Production reads them on the proof-stat pool.
    fn mapped_files(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
    ) -> Vec<Result<FileIdentity, String>> {
        ranges
            .iter()
            .map(|&(start, end)| self.mapped_file(pid, start, end))
            .collect()
    }
    fn mapped_files_reserved(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        lease: Option<FdLease>,
    ) -> Vec<Result<FileIdentity, String>> {
        let results = self.mapped_files(pid, ranges);
        drop(lease);
        results
    }
    fn open(&mut self, pid: u32) -> Result<Self::Pin, String>;
    fn start_time(&self, pin: &Self::Pin) -> Option<u64>;
    fn still_the_same(&self, pin: &Self::Pin) -> bool;
    fn exe(&self, pid: u32) -> Option<ExeIdentity>;
    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String>;
    fn gone(&self, pid: u32) -> bool;
    /// Mint (and stash) the validated group member for a zombie-leader
    /// confirm, so reads route to the live survivor. Called once per
    /// prepare, right after `open`, with the confirm pin the member's
    /// original must derive from (never a fresh numeric reopen); `Ok`
    /// with no stash means the ordinary path (a live leader, no lone
    /// survivor, or any custody refusal — a zombie then stays exited).
    /// `Err` only when the proof could not be attempted (spent budget
    /// or deadline), which the caller reports as the loss instead of
    /// an exit.
    fn mint_member(
        &mut self,
        _pid: u32,
        _pin: &Self::Pin,
        _budget: &mut CaptureWorkBudget,
    ) -> Result<(), Confirmation> {
        Ok(())
    }
    /// Move the stashed member into the preparation. Called once per
    /// prepare, after the reads it served.
    fn take_member(&mut self) -> Option<RetainedGroupMember> {
        None
    }
    /// Return a taken member to the stash for range proofs. The
    /// preparation takes the member for the finish, but userspace range
    /// proofs route via the stash: the driver returns it before the
    /// reads and takes it back before the finish. The default drops
    /// (IOs without a stash); live confirms carry `None` either way.
    fn return_member(&mut self, _pid: u32, _member: Option<RetainedGroupMember>) {
        drop(_member);
    }
}

/// The proof reads of `ranges` keyed by range. A range whose result is
/// missing (never expected) is left out, which every consumer reads as
/// unproven: fail closed.
pub(crate) fn read_ranges_reserved<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    ranges: &[(u64, u64)],
    resources: Option<&IoResources>,
) -> MappedIdentities {
    if ranges.is_empty() {
        return MappedIdentities::new();
    }
    let lease = match resources.map(IoResources::transient).transpose() {
        Ok(lease) => lease,
        Err(error) => {
            return ranges
                .iter()
                .map(|&range| (range, RangeProof::Unavailable(error.clone())))
                .collect();
        }
    };
    ranges
        .iter()
        .copied()
        .zip(
            io.mapped_files_reserved(pid, ranges, lease)
                .into_iter()
                .map(RangeProof::from),
        )
        .collect()
}

fn read_ranges<Io: ConfirmIo>(io: &mut Io, pid: u32, ranges: &[(u64, u64)]) -> MappedIdentities {
    read_ranges_reserved(io, pid, ranges, None)
}

/// The unpinned proof reads of `ranges` (each once): charged in order
/// first; out of budget, the rest stay unproven (unexamined), exactly as
/// reading one at a time would leave them.
pub(crate) fn stat_unpinned<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
) -> MappedIdentities {
    if budget.has_collection_work() {
        let mut answers = MappedIdentities::new();
        for &range in ranges {
            if answers.contains_key(&range) {
                continue;
            }
            if budget.spend(1).is_err() {
                break;
            }
            answers.insert(
                range,
                RangeProof::from(io.mapped_file(pid, range.0, range.1)),
            );
        }
        return answers;
    }
    let mut charged = Vec::new();
    let mut seen = BTreeSet::new();
    for &range in ranges {
        if !seen.insert(range) {
            continue;
        }
        if budget.spend(1).is_err() {
            break;
        }
        charged.push(range);
    }
    read_ranges(io, pid, &charged)
}

/// The opt-in adapter's idle fallback charges once and closes proof-directory
/// custody under the same owner. The default userspace function is unchanged.
pub(crate) fn stat_unpinned_reserved<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
    resources: &IoResources,
) -> MappedIdentities {
    let mut charged = Vec::new();
    let mut seen = BTreeSet::new();
    let mut answers = MappedIdentities::new();
    for &range in ranges {
        if !seen.insert(range) {
            continue;
        }
        if budget.spend(1).is_err() {
            break;
        }
        if budget.has_collection_work() {
            answers.extend(read_ranges_reserved(io, pid, &[range], Some(resources)));
        } else {
            charged.push(range);
        }
    }
    if !budget.has_collection_work() {
        answers = read_ranges_reserved(io, pid, &charged, Some(resources));
    }
    answers
}

/// One confirmation: pin, exe, maps re-read, exe again, then the pin must
/// still hold and both exe reads agree. Only then does the snapshot count.
pub(crate) fn lost_with<Io: ConfirmIo>(
    io: &Io,
    pid: u32,
    loss: AttributionLoss,
    detail: String,
) -> Confirmation {
    if io.gone(pid) {
        Confirmation::Exited
    } else {
        Confirmation::Lost(loss, detail)
    }
}

fn stopped_confirmation() -> Confirmation {
    Confirmation::Lost(
        AttributionLoss::Budget,
        "cgroup confirmation stopped or shared work allowance exhausted".into(),
    )
}

pub(crate) fn prepare_confirmation<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    prove: &BTreeSet<ObjectKey>,
    budget: &mut CaptureWorkBudget,
    resources: Option<&IoResources>,
) -> Result<PreparedConfirmation<Io::Pin>, Confirmation> {
    let controlled = budget.has_collection_work();
    if controlled && !budget.poll_collection(1) {
        return Err(stopped_confirmation());
    }
    let transient = resources
        .map(IoResources::transient)
        .transpose()
        .map_err(|error| Confirmation::Lost(AttributionLoss::ConfirmUnreadable, error))?;
    let lease = resources
        .map(IoResources::pin)
        .transpose()
        .map_err(|error| Confirmation::Lost(AttributionLoss::ConfirmUnreadable, error))?;
    let pin = io
        .open(pid)
        .map(|pin| ReservedPin { pin, _lease: lease })
        .map_err(|error| lost_with(io, pid, AttributionLoss::ConfirmUnreadable, error))?;
    if controlled && !budget.poll_collection(1) {
        return Err(stopped_confirmation());
    }
    // The open phase routes zombie leaders to member custody before any
    // read: exe, maps and map_files then serve the live survivor. The
    // mint derives its original from this confirm pin, never by number.
    io.mint_member(pid, &pin.pin, budget)?;
    let before = io.exe(pid).ok_or_else(|| {
        lost_with(
            io,
            pid,
            AttributionLoss::ConfirmUnreadable,
            "the exe identity could not be read".into(),
        )
    })?;
    if controlled && !budget.poll_collection(1) {
        return Err(stopped_confirmation());
    }
    let read = io.maps(pid, budget);
    let entries = read.map_err(|reason| {
        if budget_refusal(&reason) {
            Confirmation::Lost(AttributionLoss::Budget, reason)
        } else {
            lost_with(io, pid, AttributionLoss::ConfirmUnreadable, reason)
        }
    })?;
    if controlled && !budget.poll_collection(entries.len() as u64 + 1) {
        return Err(stopped_confirmation());
    }
    let ranges = proof_ranges(&entries, prove);
    // The scoped collector deliberately uses its immediate serial adapter:
    // spend its shared allowance at each proof read, so a returning read can
    // stop the suffix. Ordinary segments charge their full request set here.
    if !controlled {
        for _ in &ranges {
            budget
                .spend(1)
                .map_err(|reason| Confirmation::Lost(AttributionLoss::Budget, reason.into()))?;
        }
    }
    drop(transient);
    Ok(PreparedConfirmation {
        pin,
        before,
        entries,
        ranges,
        member: io.take_member(),
    })
}

/// Live final checks consume the original pin only after all segment proofs.
pub(crate) fn finish_confirmation<Io: ConfirmIo>(
    io: &Io,
    pid: u32,
    prepared: PreparedConfirmation<Io::Pin>,
    mapped: MappedIdentities,
    resources: Option<&IoResources>,
    budget: &mut CaptureWorkBudget,
) -> Confirmation {
    let controlled = budget.has_collection_work();
    if controlled && !budget.poll_collection(1) {
        return stopped_confirmation();
    }
    let _transient = match resources.map(IoResources::transient).transpose() {
        Ok(lease) => lease,
        Err(error) => return Confirmation::Lost(AttributionLoss::ConfirmUnreadable, error),
    };
    // The member exe re-read serves zombie leaders, whose own exe link
    // is unreadable; live confirms see the ordinary read unchanged. A
    // carried member is the ONLY exe authority: when its re-proof
    // refuses (a same-binary nonleader exec released the survivor TID
    // while the TGID exe serves the same binary), falling back to the
    // TGID exe would confirm on pre-exec proofs.
    let after = match prepared.member.as_ref() {
        Some(member) => member.read_exe_identity(),
        None => io.exe(pid),
    };
    if controlled && !budget.poll_collection(1) {
        return stopped_confirmation();
    }
    if !io.still_the_same(&prepared.pin.pin) {
        return lost_with(
            io,
            pid,
            AttributionLoss::GenerationChanged,
            "the process generation changed during the confirmation read".into(),
        );
    }
    match after {
        Some(after) if after == prepared.before => {}
        Some(_) => {
            return Confirmation::Lost(
                AttributionLoss::ExecChanged,
                "the exe identity changed during the confirmation read (exec)".into(),
            );
        }
        None => {
            return lost_with(
                io,
                pid,
                AttributionLoss::ConfirmUnreadable,
                "the exe identity could not be re-read".into(),
            );
        }
    }
    if controlled && !budget.poll_collection(1) {
        return stopped_confirmation();
    }
    let Some(start_time) = io.start_time(&prepared.pin.pin) else {
        return Confirmation::Lost(
            AttributionLoss::ConfirmUnreadable,
            "the start time is unreadable; the generation cannot be joined".into(),
        );
    };
    Confirmation::Confirmed(ConfirmedRead {
        start_time,
        exe: prepared.before,
        entries: prepared.entries,
        mapped,
    })
}

pub(crate) fn confirm_with_resources<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    prove: &BTreeSet<ObjectKey>,
    budget: &mut CaptureWorkBudget,
    resources: Option<&IoResources>,
) -> Confirmation {
    let mut prepared = match prepare_confirmation(io, pid, prove, budget, resources) {
        Ok(prepared) => prepared,
        Err(confirmation) => return confirmation,
    };
    // The preparation took the member for the finish, but range proofs
    // route via the IO stash: return it for the reads, take it back for
    // the finish. Live confirms carry `None`, so this is a no-op there.
    io.return_member(pid, prepared.member.take());
    let mapped = if budget.has_collection_work() {
        let mut mapped = MappedIdentities::new();
        for &range in &prepared.ranges {
            if let Err(reason) = budget.spend(1) {
                // The member stays stashed in the IO and drops with it;
                // the next mint clears any reuse.
                return Confirmation::Lost(AttributionLoss::Budget, reason.into());
            }
            mapped.extend(read_ranges_reserved(io, pid, &[range], resources));
        }
        mapped
    } else {
        read_ranges_reserved(io, pid, &prepared.ranges, resources)
    };
    prepared.member = io.take_member();
    finish_confirmation(io, pid, prepared, mapped, resources, budget)
}

pub(crate) fn confirm_with<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    prove: &BTreeSet<ObjectKey>,
    budget: &mut CaptureWorkBudget,
) -> Confirmation {
    confirm_with_resources(io, pid, prove, budget, None)
}

/// The `map_files` error that means "no mapping is at this range now":
/// `ENOENT` from the entry (unmapped, or split or merged by a remap since
/// the maps read) or from the directory (the process is gone). Never a
/// missing privilege, which is `EPERM`/`EACCES`.
pub(crate) const RANGE_NOT_MAPPED: &str = "no mapping is at this range now (ENOENT: unmapped or remapped since the maps read, or the \
     process exited)";

fn map_files_error(error: std::io::Error) -> String {
    if error.raw_os_error() == Some(libc::ENOENT) {
        RANGE_NOT_MAPPED.to_string()
    } else {
        error.to_string()
    }
}

/// Production confirmation: `PidPin` (pidfd plus start time), the exe
/// metadata the caller adapter reads, a budget-charged maps re-read, and
/// `map_files` stats relative to one `/proc/<pid>/map_files` directory
/// (DR-C1b-3), opened at the first range and dropped with this value, so
/// it is never held past the confirmation or stat batch that opened it.
/// Zombie leaders additionally stash one retained survivor (with its own
/// private owner) for the current confirm; live leaders never touch it.
pub(crate) struct OsConfirmIo<'p> {
    map_files: Option<(u32, Result<Arc<HeldMapFiles>, String>)>,
    /// The collection's proof-stat pool (`None`: read on this thread).
    pools: ProofPools<'p>,
    #[cfg(test)]
    observer: Option<Arc<Mutex<ProofTrace>>>,
    /// The stashed survivor for the current zombie-leader confirm,
    /// keyed by pid: `mint_member` sets it, `take_member` moves it out.
    /// Reads route through it only for its own pid.
    member: Option<(u32, RetainedGroupMember)>,
    /// The member's minter, kept alive exactly while the member lives:
    /// the member only borrows it, so dropping this first would refuse
    /// every member read. A `ReservedPin`: the dup'd pidfd closes before
    /// its member-owner lease returns, like every other held FD.
    minter: Option<ReservedPin<Arc<crate::process::PidPin>>>,
    /// A cold-minted member handed in from outside (never minted here),
    /// waiting for its pid's next prepare, with its minter. Separate
    /// from the stash so a handoff never disturbs an in-flight confirm;
    /// the mint prologue moves a matching validated handoff into the
    /// stash and drops any other.
    handed: Option<(u32, RetainedGroupMember)>,
    handed_minter: Option<ReservedPin<Arc<crate::process::PidPin>>>,
    /// The member's private reservation owner: exactly two retained
    /// slots (the member directory plus the dup'd original pidfd) plus
    /// one transient unit, sized for a single confirm. The confirm path
    /// that needs no shared owner (and the shared census, which never
    /// sees member leases) both stay untouched.
    member_owner: ReservationOwner,
}

impl Default for OsConfirmIo<'_> {
    fn default() -> Self {
        Self::with_pool(None)
    }
}

/// The local-syscall grace for a member mint: a handful of nonblocking
/// reads, capped by the confirm budget's own deadline when it has one.
/// Expiry fails closed (no member, ordinary path).
const MINT_DEADLINE_GRACE: Duration = Duration::from_secs(1);

fn member_owner() -> ReservationOwner {
    // Exactly the reserved envelope for one member (two retained slots —
    // the member directory plus the dup'd original pidfd — and one
    // transient unit, inside the immediate floor): the minimal policy
    // `ReservationOwner::new` accepts.
    ReservationOwner::new(SegmentPolicy {
        headroom: 7,
        workers: 1,
        retained: 2,
        max_ranges: 0,
    })
}

fn mint_deadline(budget: &CaptureWorkBudget) -> Instant {
    let grace = Instant::now() + MINT_DEADLINE_GRACE;
    let capped = budget.effective_deadline_ns().and_then(|limit| {
        let clock = crate::attach::monotonic_ns()?;
        let left = limit.checked_sub(clock)?;
        Instant::now().checked_add(Duration::from_nanos(left))
    });
    capped.map(|deadline| deadline.min(grace)).unwrap_or(grace)
}

/// The lone survivor hint for a zombie leader: exactly one non-leader
/// task listed. Zero survivors (a dead group) and ambiguous groups
/// (several survivors) both yield `None` — the ordinary path, which
/// stays exited for a zombie.
fn lone_survivor_tid(pid: u32, budget: &mut CaptureWorkBudget) -> Option<u32> {
    if budget.spend(1).is_err() {
        return None;
    }
    let mut lone = None;
    let mut extra = false;
    let entries = std::fs::read_dir(format!("/proc/{pid}/task")).ok()?;
    for entry in entries {
        let tid: u32 = entry.ok()?.file_name().to_string_lossy().parse().ok()?;
        if tid == pid {
            continue;
        }
        if lone.is_some() {
            extra = true;
            break;
        }
        lone = Some(tid);
    }
    if extra { None } else { lone }
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ProofTrace {
    pub opened: usize,
    pub closed: usize,
    pub reads: Vec<(u32, u64, u64, std::thread::ThreadId, Option<String>)>,
}

/// A held `map_files` directory as a pool-shareable proof source, with
/// `ENOENT` read as [`RANGE_NOT_MAPPED`].
#[derive(Clone, Default)]
struct DropFence(Arc<(Mutex<bool>, Condvar)>);

impl DropFence {
    fn wait(&self) {
        let (closed, changed) = &*self.0;
        let mut closed = closed.lock().unwrap_or_else(|error| error.into_inner());
        while !*closed {
            closed = changed
                .wait(closed)
                .unwrap_or_else(|error| error.into_inner());
        }
    }
    fn complete(&self) {
        let (closed, changed) = &*self.0;
        *closed.lock().unwrap_or_else(|error| error.into_inner()) = true;
        changed.notify_all();
    }
}

struct HeldMapFiles {
    dir: Option<MapFilesDir>,
    lease: Option<FdLease>,
    closed: DropFence,
    #[cfg(test)]
    observer: Option<(u32, Arc<Mutex<ProofTrace>>)>,
}

impl Drop for HeldMapFiles {
    fn drop(&mut self) {
        // Result delivery does not establish final Arc destruction. Close
        // the actual FD first, return its capacity, then signal observers.
        drop(self.dir.take());
        drop(self.lease.take());
        #[cfg(test)]
        if let Some((_, observer)) = &self.observer {
            observer.lock().unwrap().closed += 1;
        }
        self.closed.complete();
    }
}

impl RangeStat for HeldMapFiles {
    fn stat(&self, start: u64, end: u64) -> Result<FileIdentity, String> {
        #[cfg(test)]
        if let Some((pid, observer)) = &self.observer {
            let thread = std::thread::current();
            observer.lock().unwrap().reads.push((
                *pid,
                start,
                end,
                thread.id(),
                thread.name().map(str::to_owned),
            ));
        }
        self.dir
            .as_ref()
            .expect("the proof directory is live")
            .identity(start, end)
            .map_err(map_files_error)
    }
}

impl OsConfirmIo<'_> {
    /// The directory of `pid`, opened at its first range.
    fn held(&mut self, pid: u32, lease: Option<FdLease>) -> Result<Arc<HeldMapFiles>, String> {
        if self.map_files.as_ref().is_none_or(|(held, _)| *held != pid) {
            let dir = MapFilesDir::open(pid)
                .map(|dir| {
                    #[cfg(test)]
                    if let Some(observer) = &self.observer {
                        observer.lock().unwrap().opened += 1;
                    }
                    Arc::new(HeldMapFiles {
                        dir: Some(dir),
                        lease,
                        closed: DropFence::default(),
                        #[cfg(test)]
                        observer: self
                            .observer
                            .as_ref()
                            .map(|observer| (pid, observer.clone())),
                    })
                })
                .map_err(map_files_error);
            self.map_files = Some((pid, dir));
        }
        match self.map_files.as_ref().map(|(_, dir)| dir) {
            Some(dir) => dir.clone(),
            None => Err("the map_files directory was not opened".into()),
        }
    }
}

impl OsConfirmIo<'_> {
    fn release_directory(&mut self) {
        let held = self.map_files.take();
        let closed = held
            .as_ref()
            .and_then(|(_, dir)| dir.as_ref().ok())
            .map(|dir| dir.closed.clone());
        drop(held);
        if let Some(closed) = closed {
            closed.wait();
        }
    }

    pub(crate) fn with_pool(pool: Option<&ProofStatPool>) -> OsConfirmIo<'_> {
        Self::with_pools(ProofPools {
            batch: pool,
            immediate: pool,
        })
    }

    pub(crate) fn with_pools(pools: ProofPools<'_>) -> OsConfirmIo<'_> {
        OsConfirmIo {
            map_files: None,
            pools,
            #[cfg(test)]
            observer: None,
            member: None,
            minter: None,
            handed: None,
            handed_minter: None,
            member_owner: member_owner(),
        }
    }

    /// Hand a cold-minted survivor into this confirm's routing: the next
    /// prepare for `pid` re-validates it and uses it instead of minting.
    /// The handoff MOVES custody — the hander drops its own handles —
    /// and the member's leases move with it (no new FD opens here; the
    /// minter clone names the hander's already-held description, so it
    /// carries no new lease).
    #[cfg_attr(not(test), allow(dead_code))] // Reached only by tests today.
    pub(crate) fn hand_cold_member(&mut self, pid: u32, minted: ColdMint) {
        self.handed = Some((pid, minted.member));
        self.handed_minter = Some(ReservedPin {
            pin: minted.minter,
            _lease: None,
        });
    }

    /// The stashed survivor, only for the confirm pid that minted it.
    fn member_for(&self, pid: u32) -> Option<&RetainedGroupMember> {
        self.member
            .as_ref()
            .filter(|(minted, _)| *minted == pid)
            .map(|(_, member)| member)
    }

    #[cfg(test)]
    pub(crate) fn observing(mut self, observer: Arc<Mutex<ProofTrace>>) -> Self {
        self.observer = Some(observer);
        self
    }
}

impl ConfirmIo for OsConfirmIo<'_> {
    type Pin = crate::process::PidPin;

    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<FileIdentity, String> {
        // One range through the stashed survivor when this pid minted it:
        // sequential, on this thread (zombie confirms are rare; no pool),
        // with the custody refusal dominating any lookup result.
        if let Some(member) = self.member_for(pid) {
            let result = member.stat_map_file(start, end);
            #[cfg(test)]
            if let Some(observer) = &self.observer {
                let thread = std::thread::current();
                observer.lock().unwrap().reads.push((
                    pid,
                    start,
                    end,
                    thread.id(),
                    thread.name().map(str::to_owned),
                ));
            }
            return result;
        }
        let result = self.held(pid, None).and_then(|dir| dir.stat(start, end));
        self.release_directory();
        result
    }

    fn mapped_files(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
    ) -> Vec<Result<FileIdentity, String>> {
        self.mapped_files_reserved(pid, ranges, None)
    }

    fn mapped_files_reserved(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        lease: Option<FdLease>,
    ) -> Vec<Result<FileIdentity, String>> {
        if ranges.is_empty() {
            return Vec::new();
        }
        // Member stats use the member's private owner internally; the
        // shared batch lease simply drops unused.
        if self.member_for(pid).is_some() {
            drop(lease);
            return ranges
                .iter()
                .map(|&(start, end)| self.mapped_file(pid, start, end))
                .collect();
        }
        let pool = self.pools.for_lease(lease.as_ref());
        let result = match self.held(pid, lease) {
            Ok(dir) => stat_batch(pool, dir, ranges),
            Err(error) => vec![Err(error); ranges.len()],
        };
        self.release_directory();
        result
    }

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        crate::process::PidPin::open(pid)
    }

    fn borrowed_pidfd<'a>(&self, pin: &'a Self::Pin) -> Option<std::os::fd::BorrowedFd<'a>> {
        pin.pidfd().ok()
    }

    fn start_time(&self, pin: &Self::Pin) -> Option<u64> {
        pin.start_time()
    }

    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        pin.still_the_same()
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        // The member exe reads relative to the retained survivor
        // directory, never the caller registry.
        if let Some(member) = self.member_for(pid) {
            return member.read_exe_identity();
        }
        crate::discovery::caller_registry::read_exe_identity(pid)
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        use crate::discovery::confirm_shards::ShardableIo as _;
        let file = self.open_maps(pid).map_err(|e| e.to_string())?;
        crate::discovery::scan::read_maps_or_refuse(file, budget, || self.maps_now())
    }

    fn gone(&self, pid: u32) -> bool {
        // A provably live survivor means the group is not gone, zombie
        // leader or not; when no member validates this stays unchanged.
        if self
            .member_for(pid)
            .is_some_and(|member| member.selector().is_ok())
        {
            return false;
        }
        crate::process::generation_dead(pid)
    }

    fn mint_member(
        &mut self,
        pid: u32,
        pin: &Self::Pin,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), Confirmation> {
        // A fresh stash every prepare: an early `Err` return skips the
        // take, so anything left here belongs to an older confirm.
        self.member = None;
        self.minter = None;
        // A handed cold member takes precedence over a fresh mint: it is
        // re-validated (never trusted blind), then moved into the stash
        // it would have minted. A handoff for another pid, or one that
        // no longer validates, drops and the ordinary mint runs.
        let handed_matches = self
            .handed
            .as_ref()
            .is_some_and(|(handed_pid, member)| *handed_pid == pid && member.selector().is_ok());
        if handed_matches {
            let (_, member) = self.handed.take().expect("a handed member matched");
            self.member = Some((pid, member));
            self.minter = self.handed_minter.take();
            return Ok(());
        }
        self.handed = None;
        self.handed_minter = None;
        if !crate::process::process_is_zombie(pid) {
            return Ok(());
        }
        if let Some(reason) = budget.check_deadline_now() {
            return Err(Confirmation::Lost(AttributionLoss::Budget, reason.into()));
        }
        let tid = match lone_survivor_tid(pid, budget) {
            Some(tid) => tid,
            None => return Ok(()),
        };
        // The original is the confirm pin's own pidfd (duplicated),
        // never a fresh numeric reopen: a reopen could name a recycled
        // pid's new process. Its lease is reserved before the dup, like
        // every other held FD.
        let lease = match self.member_owner.batch().pin() {
            Ok(lease) => lease,
            Err(_) => return Ok(()),
        };
        let original = match pin.try_clone() {
            Ok(pin) => Arc::new(pin),
            Err(_) => return Ok(()),
        };
        let deadline = mint_deadline(budget);
        match RetainedGroupMember::acquire(&original, tid, &self.member_owner, budget, deadline) {
            Ok(member) => {
                self.member = Some((pid, member));
                self.minter = Some(ReservedPin {
                    pin: original,
                    _lease: Some(lease),
                });
                Ok(())
            }
            // Any custody refusal keeps the ordinary path (a zombie
            // then stays exited); a spent budget self-corrects, because
            // the ordinary maps read fails the same budget afterwards.
            Err(_) => Ok(()),
        }
    }

    fn take_member(&mut self) -> Option<RetainedGroupMember> {
        self.member.take().map(|(_, member)| member)
    }

    fn return_member(&mut self, pid: u32, member: Option<RetainedGroupMember>) {
        // The minter never moves (take leaves it): the returned member's
        // borrow stays valid for the proof reads.
        match member {
            Some(member) => self.member = Some((pid, member)),
            None => self.member = None,
        }
    }
}

/// The original-file witness's confirm IO: every `map_files` proof is
/// refused, so a confirm that loses its kernel run yields unavailable
/// proofs instead of a userspace `(dev, ino)` edge. Everything else
/// (pins, maps, exe, generation checks, member custody) delegates
/// untouched — including [`ConfirmIo::borrowed_pidfd`], without which
/// the kernel run itself would fall back.
pub(crate) struct WitnessNoFallback<Io> {
    inner: Io,
}

impl<Io> WitnessNoFallback<Io> {
    pub(crate) fn new(inner: Io) -> Self {
        Self { inner }
    }
}

/// The refusal every userspace proof attempt gets. Fixed: the witness
/// maps it to the gap, never to an edge.
pub(crate) const WITNESS_NO_USERSPACE_PROOF: &str =
    "the original-file witness refuses userspace proof";

impl<Io: ConfirmIo> ConfirmIo for WitnessNoFallback<Io> {
    type Pin = Io::Pin;

    fn borrowed_pidfd<'a>(&self, pin: &'a Self::Pin) -> Option<std::os::fd::BorrowedFd<'a>> {
        self.inner.borrowed_pidfd(pin)
    }

    fn mapped_file(&mut self, _pid: u32, _start: u64, _end: u64) -> Result<FileIdentity, String> {
        Err(WITNESS_NO_USERSPACE_PROOF.to_string())
    }

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        self.inner.open(pid)
    }

    fn start_time(&self, pin: &Self::Pin) -> Option<u64> {
        self.inner.start_time(pin)
    }

    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        self.inner.still_the_same(pin)
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        self.inner.exe(pid)
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        self.inner.maps(pid, budget)
    }

    fn gone(&self, pid: u32) -> bool {
        self.inner.gone(pid)
    }

    fn mint_member(
        &mut self,
        pid: u32,
        pin: &Self::Pin,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), Confirmation> {
        self.inner.mint_member(pid, pin, budget)
    }

    fn take_member(&mut self) -> Option<RetainedGroupMember> {
        self.inner.take_member()
    }

    fn return_member(&mut self, pid: u32, member: Option<RetainedGroupMember>) {
        self.inner.return_member(pid, member);
    }
}

impl crate::discovery::confirm_shards::ShardableIo for OsConfirmIo<'_> {
    type Maps = std::fs::File;

    fn open_maps(&mut self, pid: u32) -> std::io::Result<Self::Maps> {
        // The survivor's maps, not the dead leader's empty ones. `maps`
        // delegates to this opener, so both route together.
        if let Some(member) = self.member_for(pid) {
            return member.open_maps().map_err(std::io::Error::other);
        }
        std::fs::File::open(format!("/proc/{pid}/maps"))
    }

    fn maps_now(&self) -> Option<u64> {
        crate::attach::monotonic_ns()
    }
}

/// The production probe: proof stats on the collection's pool, if any.
#[derive(Default)]
pub(crate) struct OsMemberProbe<'p> {
    pub pool: Option<&'p ProofStatPool>,
}

impl MemberProbe for OsMemberProbe<'_> {
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        let mut io = OsConfirmIo::with_pool(self.pool);
        confirm_with(&mut io, pid, prove, budget)
    }

    fn stat_ranges(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        let mut io = OsConfirmIo::with_pool(self.pool);
        stat_unpinned(&mut io, pid, ranges, budget)
    }
}

#[cfg(test)]
#[path = "sweep_attribution_tests.rs"]
mod tests;
