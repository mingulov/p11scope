//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/cache.rs
//!
//! Consulting cached facts before opening a file.

use super::*;

/// Identity of one inspected file: the maps-comparable (device, inode) plus the
/// `(ino, size, ctime)` pin the inspection was read under, plus the held
/// fd's own `st_dev`. The maps half alone cannot tell apart two Btrfs
/// subvolume files (one maps device for every subvolume) that share an
/// inode number, size and change time; the fd device (the subvolume's
/// anonymous device) can. Both store and lookup read it from the opened
/// fd, so the comparison is like-for-like. A repeat pin of the unchanged
/// file reuses the cached inspection with zero reads; a changed file
/// misses and is read (and charged) again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InspectedFileKey {
    pub(crate) device: Device,
    pub(crate) inode: u64,
    pub(crate) pin: Pin,
    pub(crate) fd_dev: u64,
}

impl InspectedFileKey {
    /// The key for one held fd from a single `fstat` of it: the pin and
    /// the fd's own `st_dev` come from the same result.
    pub(crate) fn of_stat(stat: &libc::stat, device: Device, inode: u64) -> Self {
        Self {
            device,
            inode,
            pin: crate::discovery::identity::pin_from_stat(stat),
            fd_dev: stat.st_dev,
        }
    }

    /// The cache key for one opened file: the maps-comparable (device,
    /// inode) the caller validated, the pin the inspection was read
    /// under, and the held fd's own `st_dev`.
    pub(crate) fn for_open_file(
        file: &File,
        device: Device,
        inode: u64,
        pin: Pin,
    ) -> Result<Self, String> {
        #[cfg(test)]
        crate::discovery::identity::provider_metadata_read_test::metadata_read();
        let fd_dev = file
            .metadata()
            .map_err(|error| format!("fstat failed: {error}"))?
            .dev();
        Ok(Self {
            device,
            inode,
            pin,
            fd_dev,
        })
    }
}

/// 9p filesystem magic: the vng guest rootfs. 9p inodes are not unique
/// (`NONUNIQUE_INODE_FILESYSTEMS`), so the post-open facts cache never
/// stores there and every scan re-opens, re-proves and re-parses every
/// mapping — over 9p round-trips that collapses admission throughput.
pub(crate) const NINE_P_MAGIC: u64 = 0x0102_1997;

/// Whether the pre-open facts consult may run for a range on this
/// filesystem: overlayfs (any mode) or 9p read-only mounts. Overlay
/// layers change identity on copy-up (a miss) and carry kernel ctime
/// (an overwrite misses), so the generation key stays exact; 9p needs
/// read-only as well because a loose-cache client could serve stale
/// attributes. Read-only 9p bytes cannot change under the key (a remount
/// shows new flags on the next consult). Every other filesystem keeps
/// the existing open-first flow byte-identical.
pub(crate) fn preopen_consult_eligible(fs_magic: Option<u64>, read_only: bool) -> bool {
    fs_magic.is_some_and(|magic| {
        magic == scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC
            || (magic == NINE_P_MAGIC && read_only)
    })
}

/// How long one pre-open entry stays valid: 60 s, the NFS attribute-cache
/// worst case, so a stale-underlay hit can never outlive the staleness
/// the open-first flow already accepts there. Fresh mounts (9p default,
/// local disks) never notice it; entries simply re-prove once a minute.
pub(crate) const PREOPEN_ENTRY_TTL_NS: u64 = 60_000_000_000;

/// Whether an entry stored at `stored_ns` is still fresh at `now_ns`.
pub(crate) fn preopen_entry_fresh(stored_ns: u64, now_ns: u64) -> bool {
    now_ns.saturating_sub(stored_ns) <= PREOPEN_ENTRY_TTL_NS
}

/// One retained pre-open entry: proven facts plus the monotonic instant
/// they were stored, for the TTL bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreopenEntry {
    pub(crate) facts: ElfExportFacts,
    pub(crate) stored_ns: u64,
}

/// Pre-open cache key: the mount namespace (the consult runs only under
/// the same mount namespace and root, so identity never crosses either),
/// the maps (device, inode) the group was keyed by, and the target file's
/// pin plus `st_dev` read from the usable path itself before any open. A
/// hit reuses facts a full examination proved for this exact generation;
/// any replacement, overwrite, remount or copy-up misses and takes the
/// full path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PreopenFileKey {
    pub(in crate::discovery::scan) mount_ns: (u64, u64),
    pub(in crate::discovery::scan) maps_device: Device,
    pub(in crate::discovery::scan) maps_inode: u64,
    pub(in crate::discovery::scan) pin: Pin,
    pub(in crate::discovery::scan) fd_dev: u64,
}

impl PreopenFileKey {
    pub(crate) fn for_target(
        mount_ns: MountNamespaceId,
        maps_device: Device,
        maps_inode: u64,
        target: &std::fs::Metadata,
    ) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            mount_ns: (mount_ns.device, mount_ns.inode),
            maps_device,
            maps_inode,
            pin: crate::discovery::identity::pin_from_metadata(target),
            fd_dev: target.dev(),
        }
    }
}

/// Filesystem identity of one usable mapping path: magic plus
/// read-only flag. Read first so ineligible filesystems pay one syscall
/// pair, not the full consult; `None` on any failure falls back.
pub(in crate::discovery::scan) fn preopen_target_fs(
    path: &std::path::Path,
) -> Option<(Option<u64>, bool)> {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = path.as_os_str().as_bytes();
    let cpath = std::ffi::CString::new(bytes).ok()?;
    // Filesystem magic via `statfs`, like `map_files_entry_file`.
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `statfs` fills `buf` for a valid C path; read only on success.
    let magic = (unsafe { libc::statfs(cpath.as_ptr(), fs.as_mut_ptr()) } == 0).then(|| {
        // SAFETY: initialized by the successful `statfs`.
        let fs = unsafe { fs.assume_init() };
        #[allow(clippy::unnecessary_cast)]
        let magic = fs.f_type as u64 & 0xffff_ffff;
        magic
    });
    // Mount flags via `statvfs` (x86_64 `statfs` omits them). An
    // unreadable filesystem is never read-only for the gate.
    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `statvfs` fills `buf` for a valid C path; read only on success.
    let read_only = if unsafe { libc::statvfs(cpath.as_ptr(), vfs.as_mut_ptr()) } == 0 {
        // SAFETY: initialized by the successful `statvfs`.
        let vfs = unsafe { vfs.assume_init() };
        vfs.f_flag & libc::ST_RDONLY != 0
    } else {
        false
    };
    Some((magic, read_only))
}

/// Whether the scanned view shares the observer's mount namespace: the
/// pre-open consult resolves usable paths in the observer root, which
/// can name the target's file only under the same namespace (and, see
/// below, the same root). Read once per scan; unreadable means no
/// consult.
pub(in crate::discovery::scan) fn preopen_same_mount_ns(view: &ProcessView) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let retained = view.mount_namespace();
    std::fs::metadata("/proc/self/ns/mnt")
        .is_ok_and(|current| current.dev() == retained.device && current.ino() == retained.inode)
}

/// Whether two root paths name the same directory: the `(dev, ino)`
/// comparison behind the same-root consult gate. Unreadable means
/// different (fail closed).
pub(in crate::discovery::scan) fn preopen_roots_match(
    observer_root: &std::path::Path,
    target_root: &std::path::Path,
) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (
        std::fs::metadata(observer_root),
        std::fs::metadata(target_root),
    ) {
        (Ok(observer), Ok(target)) => {
            observer.dev() == target.dev() && observer.ino() == target.ino()
        }
        _ => false,
    }
}

/// Whether the scanned view shares the observer's root directory: the
/// same mount namespace does not imply the observer path names the
/// target's file (a chrooted target keeps its namespace but resolves
/// the same path to a different file). The consult stats the usable
/// path in the observer root, so differing roots must re-prove via the
/// full path, never reuse. Read once per scan; unreadable means no
/// consult.
pub(in crate::discovery::scan) fn preopen_same_root(view: &ProcessView) -> bool {
    preopen_roots_match(
        std::path::Path::new("/proc/self/root"),
        std::path::Path::new(&format!("/proc/{}/root", view.pid())),
    )
}

/// Whether the pre-open consult is forced on (tests only; production
/// reads the thread-local default of false).
pub(in crate::discovery::scan) fn preopen_consult_forced() -> bool {
    #[cfg(test)]
    {
        FORCE_PREOPEN_FACTS_CONSULT.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Whether every range in the group resolves to one file path: the
/// consult stats a single path, so a group spanning distinct paths
/// (hardlinks, or same-key different files on exotic filesystems) keeps
/// the full path, whose guards sort out each range.
pub(in crate::discovery::scan) fn preopen_group_single_path(
    group: &[&MapEntry],
    map_index: &MapIndex<'_>,
) -> bool {
    let mut paths = group
        .iter()
        .filter_map(|entry| match map_index.resolve(entry.start) {
            Resolved::File {
                path: MappedPath::Usable(path),
                ..
            } => Some(path),
            _ => None,
        });
    match paths.next() {
        None => false,
        Some(first) => paths.all(|path| path == first),
    }
}

/// Whether the pre-open consult may run for this group at the call
/// site: replaced-file joins, narrowed runs, custody offers, hinted runs
/// and excluded runs all keep the full path (their attribution needs
/// the open file). Each clause is a fail-closed guard with its own twin.
pub(in crate::discovery::scan) fn preopen_call_site_eligible(
    deleted_open: bool,
    narrowed_out: bool,
    custody_present: bool,
    hints_empty: bool,
    exclude_paths_empty: bool,
    exclude_names_empty: bool,
) -> bool {
    !deleted_open
        && !narrowed_out
        && !custody_present
        && hints_empty
        && exclude_paths_empty
        && exclude_names_empty
}

/// Whether the pre-open consult stores proven facts: a Miss key, a
/// cleanly guarded examination, and a readable clock. Unproven-overlay
/// files resolve later via the witness and never store.
pub(in crate::discovery::scan) fn preopen_should_store(
    preopen_key: Option<PreopenFileKey>,
    guarded: GuardOutcome,
    now_ns: Option<u64>,
) -> Option<(PreopenFileKey, u64)> {
    match (preopen_key, guarded, now_ns) {
        (Some(key), GuardOutcome::Proven, Some(now)) => Some((key, now)),
        _ => None,
    }
}

/// Outcome of one pre-open facts consult for a usable-path group.
pub(in crate::discovery::scan) enum PreopenConsult {
    /// No consult ran (gated out, unreadable, or the budget refused the
    /// lookup step): take the full path exactly as without the consult.
    Skip,
    /// No entry for this generation: take the full path, then store
    /// proven non-provider facts under the returned key.
    Miss(PreopenFileKey),
    /// Proven facts plus the target identity to synthesize the examined
    /// entry from: non-provider files skip the open entirely, while
    /// hook-bearing files still fall through to the full path.
    Hit(ElfExportFacts, MappedFile),
}

/// Consult proven facts before opening: on eligible mounts (overlayfs,
/// 9p read-only; or forced in tests), reuse a previous full examination
/// of this exact file generation instead of reopening, re-proving and
/// re-parsing it. The caller keeps narrowed, deleted, custody-held,
/// hinted and excluded groups on the full path; inside, multi-path
/// groups, foreign namespaces, differing roots, getter matches,
/// unreadable inputs and budget refusals of the lookup step itself also
/// fall back.
#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::scan) fn preopen_consult(
    view: &ProcessView,
    key: ObjectKey,
    group: &[&MapEntry],
    map_index: &MapIndex<'_>,
    usable: &std::path::Path,
    budget: &mut CaptureWorkBudget,
    same_mount_ns: bool,
    same_root: bool,
) -> PreopenConsult {
    use std::os::unix::fs::MetadataExt as _;
    if !(same_mount_ns && same_root && preopen_group_single_path(group, map_index)) {
        return PreopenConsult::Skip;
    }
    let forced = preopen_consult_forced();
    // Filesystem first: ineligible filesystems fall back before paying
    // for identity. Forced tests skip the gate (their tmpfs never has
    // it) but still read real identity below.
    let (magic, read_only) = match preopen_target_fs(usable) {
        Some(identity) => identity,
        None if forced => (None, false),
        None => {
            return PreopenConsult::Skip;
        }
    };
    if !(forced || preopen_consult_eligible(magic, read_only)) {
        return PreopenConsult::Skip;
    }
    let Ok(target) = std::fs::metadata(usable) else {
        return PreopenConsult::Skip;
    };
    if budget
        .getter_objects
        .contains(&(target.dev(), target.ino()))
    {
        return PreopenConsult::Skip;
    }
    if budget.spend(1).is_err() {
        return PreopenConsult::Skip;
    }
    let candidate =
        PreopenFileKey::for_target(view.mount_namespace(), key.device, key.inode, &target);
    let Some(now_ns) = crate::attach::monotonic_ns() else {
        return PreopenConsult::Skip;
    };
    match budget.preopen_facts_for(&candidate, now_ns) {
        Some(facts) => {
            let mapped = MappedFile {
                identity: FileIdentity {
                    dev: target.dev(),
                    ino: target.ino(),
                },
                fs_magic: magic,
            };
            #[cfg(test)]
            {
                budget.preopen_hits = budget.preopen_hits.saturating_add(1);
            }
            PreopenConsult::Hit(facts, mapped)
        }
        None => PreopenConsult::Miss(candidate),
    }
}
