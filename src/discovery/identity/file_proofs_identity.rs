//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;

pub(super) const AMBIGUOUS_SUBJECT: &str = "discovery subject";
/// The internal ambiguity skip reason, shared with renderers and fixtures
/// so a rewording cannot silently drift from the production text.
pub(crate) const AMBIGUOUS_REASON: &str = "physical identity is ambiguous: equal mapping keys had unequal, unavailable, or unproven (inode numbers not unique) full opened-file identities; the collision group was not attached";

pub(super) fn ambiguous_identity_skip() -> Skipped {
    Skipped {
        subject: AMBIGUOUS_SUBJECT.into(),
        reason: AMBIGUOUS_REASON.into(),
    }
}

/// What was noted about a file when it was opened.
pub(super) struct Opening<'a> {
    pub(super) key: ObjectKey,
    pub(super) mapping: MappingFileKey,
    pub(super) fd_dev: u64,
    pub(super) path: &'a str,
    pub(super) file: &'a std::fs::File,
    pub(super) proof: &'a FileProof,
}

impl<'a> From<&'a Entry> for Opening<'a> {
    fn from(entry: &'a Entry) -> Self {
        Self {
            key: entry.raw.key,
            mapping: entry.mapping,
            fd_dev: entry.fd_dev,
            path: &entry.path,
            file: &entry.file,
            proof: &entry.proof,
        }
    }
}

impl Opening<'_> {
    /// Whether one path of one mount was opened twice with the same metadata. A
    /// path leads to one file at a time, and another one there, also a copy in
    /// the upper layer of an overlay, has another change time.
    pub(super) fn is_one_path(&self, other: &Self) -> bool {
        self.mapping == other.mapping
            && self.fd_dev == other.fd_dev
            && self.path == other.path
            && self.proof.same_reading(other.proof)
    }

    /// Whether both are one file by what is known without the kernel. Another
    /// mount of a file (a container with the provider of the host) has another
    /// `mount_id` and the same key. Where a daemon or a counter that wraps
    /// chooses the numbers, nothing is proven.
    pub(super) fn is_same_file(&self, other: &Self) -> bool {
        (self.mapping == other.mapping && self.fd_dev == other.fd_dev || self.key == other.key)
            && self.proof.same_reading(other.proof)
            && (self.is_one_path(other)
                && stat_names_the_bytes(self.file)
                && stat_names_the_bytes(other.file)
                || OpenedFile::of(self.file).sameness(&OpenedFile::of(other.file))
                    == Sameness::Same)
    }
}

/// Whether both entries hold one file with the same bytes, read under the same
/// metadata or by a name that is one of it: what [`Entry::sameness`] knows
/// before it asks the kernel.
pub(super) fn ordinary_identity_equal(left: &Entry, right: &Entry) -> bool {
    !left.sha256.is_empty()
        && left.sha256 == right.sha256
        && (Opening::from(left).is_same_file(&Opening::from(right)) || left.shares_a_name(right))
}

/// The complete comparable mapping identity of an opened fd. `mapping_file_key`
/// resolves fdinfo's mount ID through mountinfo, so btrfs subvolumes and overlay are
/// compared in the same representation `/proc/<pid>/maps` uses. Missing mount data is
/// incomparable and fails closed; `st_dev` is never substituted.
pub(crate) fn identity_of(
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
) -> Result<MappingFileKey, String> {
    let table = own_mount_table(budget)?;
    identity_of_in_mountinfo(file, &table, budget)
}

/// This process's own mount table, read now and under the budget.
pub(super) fn own_mount_table(budget: &mut CaptureWorkBudget) -> Result<String, String> {
    std::fs::File::open("/proc/self/mountinfo")
        .map_err(|error| format!("cannot open observer mount table: {error}"))
        .and_then(|table| read_mountinfo(table, budget).map_err(|error| error.to_string()))
}

/// Adapts the capture budget to the shared probe's accounting surface.
/// Each method is the same call the inlined probe made, so charging is
/// identical; the helper passes an unbounded budget instead.
pub(super) struct BudgetAdapter<'a>(pub(super) &'a mut CaptureWorkBudget);

impl scopekit_heldfile::ProbeBudget for BudgetAdapter<'_> {
    fn probe_expired(&mut self) -> bool {
        self.0.check_deadline_now().is_some()
    }

    fn probe_allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize {
        self.0.allowed_io(operation_bytes, wanted)
    }

    fn probe_spend(&mut self) -> bool {
        self.0.spend(1).is_ok()
    }

    fn probe_record_io(&mut self, bytes: usize) {
        self.0.record_io(bytes)
    }
}

/// Whether one opened fd may stand for a maps identity: equal keys accept
/// without consulting the probe; a split identity accepts only when the
/// kernel renders this exact fd at the maps key.
pub(crate) fn opened_file_matches_maps(
    file: &std::fs::File,
    fd_key: ObjectKey,
    maps_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> bool {
    scopekit_identity::file::rows::row_means(
        maps_key,
        fd_key,
        file,
        &mut BudgetAdapter(budget),
        probe,
    )
}

/// The maps key to retry a snapshot with when an overlay fd's own key found
/// no mapping: `None` unless the kernel renders this exact fd at a
/// *different* key, so a pointless same-key retry never runs.
pub(crate) fn self_mapped_fallback_key(
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> Option<ObjectKey> {
    scopekit_identity::file::probe::self_mapped_fallback_key(
        file,
        maps_file_key(fd_key),
        &mut BudgetAdapter(budget),
        probe,
    )
    .map(maps_object_key)
}

/// [`self_mapped_fallback_key`] with the full probe answer: the pin-time
/// drain latches [`PROBED_MAPS_UNPROVEN_NOTE`] on `Inconclusive`, where the
/// snapshot retry only needs the `Split` key.
pub(crate) fn self_mapped_fallback_detailed(
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> SelfMappedFallback {
    scopekit_identity::file::probe::self_mapped_fallback_detailed(
        file,
        maps_file_key(fd_key),
        &mut BudgetAdapter(budget),
        probe,
    )
}

/// The scan's accept/refuse comparison for one opened fd against its maps
/// key, under the capture budget (see
/// [`scopekit_identity::file::rows::check_row_means`]).
pub(crate) fn check_opened_key(
    file: &std::fs::File,
    actual: ObjectKey,
    expected: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> Result<(), String> {
    scopekit_identity::file::rows::check_row_means(
        expected,
        actual,
        file,
        &mut BudgetAdapter(budget),
        &KernelSelfMappingProbe,
    )
}

/// The same comparison where mount resolution is impossible: `actual` is the
/// file's [`scopekit_identity::file::rows::row_hint`].
pub(crate) fn check_unresolved_key(
    file: &std::fs::File,
    actual: ObjectKey,
    expected: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> Result<(), String> {
    check_opened_key(file, actual, expected, budget)
}

/// Whether `mapped` may be reused for a held, pin-unchanged `file`
/// without a fresh self-mapping: the [`MappedFile::may_retain`]
/// filesystems, plus tmpfs mounts with proven-unique inodes. Tmpfs with
/// `inode64` (the modern default) names one file per number exactly like
/// the allowlisted filesystems; with `inode32` the 32-bit counter wraps
/// and two live files can share a number, so retention stays off there.
/// Both the stored proof and the live fd must agree on tmpfs, and the
/// mount's uniqueness is re-verified per call (reads only: fstatfs plus
/// the bounded mount-table lookup, no mapping and no epoch churn); any
/// classification failure fails closed to a fresh probe. The pin recheck
/// at the call site still guards content changes. Without this every
/// sweep pass re-maps every tmpfs object in the multi-threaded observer,
/// and each of those mappings globalizes the file's instance epoch,
/// shedding calls stamped before the re-verified observation.
pub(crate) fn retainable_for(mapped: &MappedFile, file: &std::fs::File) -> bool {
    mapped.may_retain()
        || (mapped.fs_magic == Some(TMPFS_SUPER_MAGIC)
            && file_system_magic(file).is_ok_and(|magic| magic == TMPFS_SUPER_MAGIC)
            && stat_names_the_bytes(file))
}
