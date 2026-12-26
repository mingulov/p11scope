//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;

/// Whether the file was reached through an overlay mount. Unlike the probe's
/// answer this reports a failure instead of guessing.
pub(super) fn on_overlayfs(file: &std::fs::File) -> Result<bool, String> {
    file_system_magic(file)
        .map(|magic| magic == scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC)
        .map_err(|error| format!("fstatfs failed while classifying overlayfs: {error}"))
}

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

pub(super) fn ordinary_identity_equal(left: &Entry, right: &Entry) -> bool {
    if left.mapping == right.mapping
        && left.fd_dev == right.fd_dev
        && left.proof.same_reading(&right.proof)
        && !left.sha256.is_empty()
        && left.sha256 == right.sha256
        // Equal mapping, pin and digest prove one file only where inode
        // numbers are unique per device; elsewhere the pair stays
        // unmerged and the collision group refuses with its ambiguity
        // note. Checked last so the common mismatch stays syscall-free.
        && file_inodes_are_unique(&left.file)
        && file_inodes_are_unique(&right.file)
    {
        return true;
    }
    same_open_file(left, right) || left.shares_a_name(right)
}

/// Same-open-file escape (cgroup-256 D): the same provider file observed
/// through two mount namespaces (a container bind-mounting the host's provider)
/// carries a different `mount_id` per mount table while remaining one attach
/// target. Merge only on proof — same key, equal pin, equal non-empty digest,
/// equal fstat `(st_dev, st_ino)` on the two retained fds, and unique inode
/// numbers on both filesystems (`same_kernel_file` refuses FUSE, network
/// filesystems and tmpfs mounted `inode32` or unresolved). `mount_id` is
/// not consulted here; anything unproven fails closed.
pub(super) fn same_open_file(left: &Entry, right: &Entry) -> bool {
    left.raw.key == right.raw.key
        && left.proof.same_reading(&right.proof)
        && !left.sha256.is_empty()
        && left.sha256 == right.sha256
        && same_kernel_file(&left.file, &right.file)
}

pub(super) fn file_sameness(left: &std::fs::File, right: &std::fs::File) -> Sameness {
    OpenedFile::of(left).sameness(&OpenedFile::of(right))
}

/// Two opened files that are proven to be one.
pub(super) fn same_kernel_file(left: &std::fs::File, right: &std::fs::File) -> bool {
    file_sameness(left, right) == Sameness::Same
}

/// The complete comparable mapping identity of an opened fd. `mapping_file_key`
/// resolves fdinfo's mount ID through mountinfo, so btrfs subvolumes and overlay are
/// compared in the same representation `/proc/<pid>/maps` uses. Missing mount data is
/// incomparable and fails closed; `st_dev` is never substituted.
pub(crate) fn identity_of(
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
) -> Result<MappingFileKey, String> {
    let table = std::fs::File::open("/proc/self/mountinfo")
        .map_err(|error| format!("cannot open observer mount table: {error}"))
        .and_then(|table| read_mountinfo(table, budget).map_err(|error| error.to_string()))?;
    identity_of_in_mountinfo(file, &table, budget)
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
            && file_inodes_are_unique(file))
}
