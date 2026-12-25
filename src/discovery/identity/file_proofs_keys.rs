//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;
use scopekit_identity::file::guard::{
    PinProofRange, PinRaw, path_is_deleted_marker, pin_proof_assembly, range_path_is_deleted_marker,
};

/// A provider-candidate object a complete deep scan opened, identified,
/// and found to export no wanted symbol: examined, not a provider. Carries
/// the held fd's `vm_file` identity (see [`StatFileId`]); an object
/// whose identity could not be read is not recorded as examined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ExaminedObject {
    pub key: ObjectKey,
    pub identity: StatFileId,
    /// [`MappedFile::key_is_identity`] for `key`: any range under the key
    /// is this file, with no per-range `map_files` stat.
    pub key_is_identity: bool,
}

/// The actual scanner-opened file; its physical lease returns after the file
/// closes. Equal metadata never makes two instances of this type one file.
pub(crate) struct HeldExaminedObject {
    pub scan: u64,
    pub ordinal: u64,
    pub examined: ExaminedObject,
    pub file: std::fs::File,
    pub _lease: scopekit_hostenv::lease::FdLease,
}

#[cfg(test)]
thread_local! {
    static SELF_MAPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Test-only: how often this thread mapped a file to read its identity.
#[cfg(test)]
pub(crate) fn self_maps_for_test() -> u64 {
    SELF_MAPS.with(std::cell::Cell::get)
}

/// The held fd's self-mapped `vm_file` (see
/// [`scopekit_identity::file::map_files::self_mapped_file`]). A refused
/// `map_files` read is reported once as the missing capability.
pub(crate) fn self_mapped_file(file: &std::fs::File) -> Result<MappedFile, String> {
    #[cfg(test)]
    SELF_MAPS.with(|maps| maps.set(maps.get() + 1));
    scopekit_identity::file::map_files::self_mapped_file(file, &mut note_map_files_lacking)
}

pub(crate) fn note_map_files_lacking() {
    crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS);
}

impl Entry {
    /// What the kernel shows for a mapping of this file, where that names no
    /// other file: never on overlayfs, on a filesystem whose inode numbers
    /// can repeat, or for an entry that stands for several files.
    pub(super) fn mapped_as_one_file(&self) -> Option<MappedFile> {
        self.mapped.filter(|mapped| {
            self.readable_again()
                && !self.collapsed
                && retainable_for(mapped, &self.file)
                && file_inodes_are_unique(&self.file)
        })
    }

    pub(super) fn reusable_mapped_file(&self) -> Option<MappedFile> {
        self.mapped.filter(|mapped| {
            !self.overlay
                && !self.collapsed
                && retainable_for(mapped, &self.file)
                && self.proof.stands(&self.file)
        })
    }

    /// The only production constructor: join worker-proven meta with
    /// its filed handle. The entry takes the filed mapped proof (its
    /// own, or the resident's when it had none).
    pub(crate) fn from_held(meta: EntryMeta, held: Held) -> Self {
        Self {
            raw: meta.raw,
            mapping: meta.mapping,
            fd_dev: meta.fd_dev,
            file: held.handle,
            pin: meta.pin,
            proof: FileProof::new(meta.pin),
            last_ok_ns: std::cell::Cell::new(meta.verified_ns),
            changed: std::cell::Cell::new(false),
            detected_ns: std::cell::Cell::new(None),
            mapped: held.mapped,
            path: meta.path,
            sha256: meta.sha256,
            build_id: meta.build_id,
            abi: meta.abi,
            exports: meta.exports,
            function_starts: meta.function_starts,
            getter_present: meta.getter_present,
            witness_fault: meta.witness_fault,
            overlay: meta.overlay,
            pre_copy_up: meta.pre_copy_up,
            collapsed: meta.collapsed,
            probed_maps_unproven: meta.probed_maps_unproven,
            probed_maps_key: meta.probed_maps_key,
        }
    }
}

/// The live VMA ranges of `entries` that name `raw`: same maps key and
/// same kernel-rendered pathname bytes, in maps order. Byte-exact on
/// purpose, and never a deletion guard by itself: a scan-produced
/// deleted path byte-matches its own deleted maps entry, so deleted
/// markers on either side select nothing (a replaced file refuses
/// with its named gap in [`pin_proof_outcome`] and in
/// [`pin_map_files_fallback`] instead of opening the still-mapped old
/// copy). The open below re-reads under the view's generation pin, so
/// a racing VMA fails closed there instead of joining under a stale
/// key.
pub(super) fn pin_fallback_ranges<'a>(
    entries: &'a [MapEntry],
    raw: &RawObjectInstance,
) -> Vec<&'a MapEntry> {
    if path_is_deleted_marker(&raw.path) {
        return Vec::new();
    }
    entries
        .iter()
        .filter(|entry| {
            ObjectKey::of(entry) == raw.key
                && entry.raw_path.as_deref() == Some(raw.path.as_bytes())
                && !range_path_is_deleted_marker(entry.raw_path.as_deref())
        })
        .collect()
}

/// The complete same-key proof set for the pin-side `map_files`
/// fallback: every fresh range under the maps key, whatever pathname
/// spelling it carries — the scan's candidate group for this key, not
/// just the range the exact-path selection opened. A same-key range at
/// another pathname with a different physical identity must refuse
/// this pin (a conflicting alias introduced after the scan), exactly
/// as the scan-side guard refuses it.
pub(super) fn pin_proof_ranges<'a>(
    entries: &'a [MapEntry],
    raw: &RawObjectInstance,
) -> Vec<&'a MapEntry> {
    entries
        .iter()
        .filter(|entry| ObjectKey::of(entry) == raw.key)
        .collect()
}

/// The pin-side proof over the complete same-key group: the opened
/// range (at `opened`) must be the held file — the first
/// held-versus-range inequality refusal — and then every proof range,
/// the opened one included, runs the scan's per-range verdict, so a
/// proven stranger refuses and a caller range whose equality needs the
/// original-file witness stays unproven (the pin cannot spend the
/// scan's per-scan witness). Reads nothing: the caller supplies the
/// fresh `map_files` identities it read under the generation pin, so
/// unit tests script every shape deterministically.
pub(super) fn pin_proof_outcome(
    held_file: &MappedFile,
    proof: &[(&MapEntry, std::io::Result<StatFileId>)],
    opened: usize,
    raw: &RawObjectInstance,
) -> Result<(), MapFilesRefusal> {
    let ranges: Vec<PinProofRange<'_>> = proof
        .iter()
        .map(|(entry, identity)| PinProofRange {
            start: entry.start,
            end: entry.end,
            is_caller: crate::discovery::sweep_attribution::is_caller_range(entry),
            deleted_marker: range_path_is_deleted_marker(entry.raw_path.as_deref()),
            identity,
        })
        .collect();
    scopekit_identity::file::guard::pin_proof_outcome(
        held_file,
        &ranges,
        opened,
        &PinRaw {
            path_deleted: path_is_deleted_marker(&raw.path),
            key: maps_file_key(raw.key),
        },
        crate::discovery::scan::REPLACED_PROVIDER_REASON,
        &mut note_map_files_lacking,
    )
}

/// Open the pinned object's VMA file through `/proc/<pid>/map_files`
/// when the target root cannot serve it (see
/// [`MappedOpenError::map_files_fallback`]): the pin twin of the scan-side
/// join, so a view the scan examined through the VMA's own link stays
/// pinnable instead of poisoning its whole raw-key group. The served fd
/// is proven like-for-like (its self-mapped `vm_file` against the
/// range's `map_files` stat — kernel identities on both sides, never
/// `fstat` vs maps), every same-key range must prove the same file, and
/// the served file runs the ordinary mount-table guard — or, under a
/// kernel-empty table that makes resolution impossible rather than
/// failed, the kernel-rendering comparison against the maps key. Only a
/// fully proven file joins; anything else keeps a named gap, and a view
/// that proves nothing still refuses exactly as before.
pub(super) fn pin_map_files_fallback(
    view: &ProcessView,
    raw: &RawObjectInstance,
    mounts: &mut MountTableCache,
    pinned_identity: ReadPinnedIdentity<'_>,
    budget: &mut CaptureWorkBudget,
) -> Result<(std::fs::File, MappingFileKey), MapFilesRefusal> {
    use MapFilesRefusal::{Refused, Unproven};
    // A scan-produced deleted path names a replaced file: refuse it
    // with the named gap before any maps read, so the fallback can
    // never open the still-mapped old copy the ordinary pin refuses.
    if path_is_deleted_marker(&raw.path) {
        return Err(Refused(
            crate::discovery::scan::REPLACED_PROVIDER_REASON.into(),
        ));
    }
    let entries = read_settled_maps(|| {
        let maps = view
            .with_filesystem(budget, |filesystem, _| {
                filesystem.open_maps().map_err(|error| error.to_string())
            })
            .map_err(Unproven)?;
        read_maps_or_refuse(maps, budget, crate::attach::monotonic_ns)
            .map_err(|error| Unproven(error.to_string()))
    })?;
    let ranges = pin_fallback_ranges(&entries, raw);
    let Some(first) = ranges.first() else {
        return Err(Unproven("the group has no VMA range to open".into()));
    };
    let (start, end) = (first.start, first.end);
    let pid = view.pid();
    let file = view
        .run_while_same(|| std::fs::File::open(format!("/proc/{pid}/map_files/{start:x}-{end:x}")))
        .map_err(Unproven)?
        .map_err(|error| {
            if error
                .raw_os_error()
                .is_some_and(crate::fd_budget::is_handle_exhaustion_errno)
            {
                MapFilesRefusal::Wait(error.to_string())
            } else {
                Unproven(error.to_string())
            }
        })?;
    let metadata = file
        .metadata()
        .map_err(|error| Unproven(error.to_string()))?;
    if !metadata.is_file() {
        return Err(Refused(format!(
            "map_files range {start:x}-{end:x} is not a regular file; refused"
        )));
    }
    // v0.8.0: the served file joins at any size, like a root-opened
    // one; downstream reads stream or map under time/progress budgets.
    // The like-for-like proof, read fresh on both sides: the served
    // fd's self-mapped `vm_file` against this range's `map_files`
    // stat. Only a proven same file joins.
    let held_file = budget
        .retained_mapped_identity(&file)
        .or_else(|| pinned_identity(&file).ok());
    let Some(held_file) = held_file else {
        return Err(Unproven(
            "the opened file has no readable vm_file identity".into(),
        ));
    };
    let ranged = view
        .run_while_same(|| map_files_identity(pid, start, end))
        .map_err(Unproven)?;
    // Every same-key range must prove the same file (the scan-side
    // `mapped_file_guard` parity): one btrfs-clone range among VMA
    // siblings refuses the join. Best effort by design: without the
    // privilege, or for a range unmapped since, the path open and key
    // match stay the proof; only a proven different file refuses. A
    // range that needs the original-file witness stays unproven: the pin
    // cannot spend the scan's per-scan witness, so that shape still
    // refuses exactly as before. [`pin_proof_outcome`] runs the verdict
    // over the identities read here.
    //
    // The proof set is the entire fresh same-key group
    // ([`pin_proof_ranges`]), while the exact-path `first` above stays
    // the range to open: a same-key range at another pathname with a
    // different physical identity refuses this pin, exactly as the
    // scan-side guard refuses it.
    let group = pin_proof_ranges(&entries, raw);
    let Some(opened) = group.iter().position(|entry| std::ptr::eq(*entry, *first)) else {
        return Err(Unproven("the opened VMA range left its maps group".into()));
    };
    let mut siblings = Vec::with_capacity(group.len().saturating_sub(1));
    for (index, entry) in group.iter().enumerate() {
        if index == opened {
            continue;
        }
        let identity = view
            .run_while_same(|| map_files_identity(pid, entry.start, entry.end))
            .map_err(Unproven)?;
        siblings.push((*entry, identity));
    }
    let Some((proof, opened)) = pin_proof_assembly(&group, opened, first, ranged, siblings) else {
        return Err(Unproven("the opened VMA range left its maps group".into()));
    };
    pin_proof_outcome(&held_file, &proof, opened, raw)?;
    // The mount-table guard below resolves through the target's mount
    // table; a sandboxed target's table reads kernel-empty (its dangling
    // root breaks path rendering), so resolution is impossible rather
    // than failed. Exempt only then: the proof above already bound this
    // fd to the VMA. An unreadable table, or a table that reads anything
    // at all, keeps the guard — a failed resolution there still refuses.
    let mountinfo_empty = matches!(
        view.open_then_cached_mountinfo(|_| Ok(()), mounts, budget),
        Ok(((), text)) if text.is_empty()
    );
    if mountinfo_empty {
        // The exemption skips the mount-table guard — the only
        // fd-key-vs-maps-key check — so bind the proven file to the maps
        // key here instead: re-stat the served fd and compare what the
        // kernel renders for it against the maps key (never raw fstat vs
        // maps: a btrfs subvolume file stats its anonymous device while
        // maps renders the filesystem device). A VMA that raced between
        // the maps read and the proof — the proof bound the current file
        // while the record keeps the stale key — refuses by name instead
        // of examining under the wrong key.
        let restated = file.metadata().map_err(|error| {
            Unproven(format!(
                "the proven file could not be re-stated for the maps-key check: {error}"
            ))
        })?;
        let fd_key = ObjectKey {
            device: Device {
                major: u64::from(libc::major(restated.dev())),
                minor: u64::from(libc::minor(restated.dev())),
            },
            inode: restated.ino(),
        };
        check_unresolved_key(&file, fd_key, raw.key, budget).map_err(Refused)?;
        // No mount row names this fd: the maps key (just proven) is the
        // identity, with an honestly-unknown mount id. Merges never
        // consult the mount id, so a proven sibling still merges; a lone
        // entry stays conservative wherever the full opened identity
        // compares. The caller's `opened_file_matches_maps` then passes
        // by construction; the binding proof is the unresolved
        // comparison above.
        let found = MappingFileKey {
            mount_id: 0,
            device_major: raw.key.device.major,
            device_minor: raw.key.device.minor,
            inode: raw.key.inode,
        };
        return Ok((file, found));
    }
    let ((), mountinfo) = view
        .open_then_cached_mountinfo(|_| Ok(()), mounts, budget)
        .map_err(Unproven)?;
    let first = identity_of_in_mountinfo(&file, mountinfo, budget);
    let found = identity_in_cached_table(view, &file, first, mounts, budget).map_err(Unproven)?;
    Ok((file, found))
}
