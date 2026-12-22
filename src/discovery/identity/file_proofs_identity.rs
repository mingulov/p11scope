//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;
use scopekit_procfs::metered;
use scopekit_procfs::mountinfo::{mount_super_options, mount_super_options_for_tmpfs_device};
/// `ovl_statfs` reports the underlying filesystem's numbers but overrides
/// `f_type` with the overlay's own magic, so this answers "was this file
/// reached *through* an overlay mount", which is the question, and not "what
/// is it ultimately stored on". Unlike the probe's fail-closed check, entry
/// construction reports an `fstatfs` failure instead of guessing.
pub(super) fn on_overlayfs(fd: RawFd) -> Result<bool, String> {
    let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fstatfs` fills `buf` for a valid fd and is only read on success.
    if unsafe { libc::fstatfs(fd, buf.as_mut_ptr()) } != 0 {
        return Err(format!(
            "fstatfs failed while classifying overlayfs: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the successful `fstatfs` above initialized `buf`.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    Ok(unsafe {
        buf.assume_init().f_type as u64 == scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC
    })
}

/// Filesystems whose inode numbers do not name one file per device: FUSE
/// (the daemon chooses them) and network filesystems (server-assigned,
/// possibly folded). C1b never matches a maps `(device, inode)` key there.
pub(super) const NONUNIQUE_INODE_FILESYSTEMS: [(u64, &str); 9] = [
    (0x6573_5546, "fuse"),
    (0x6969, "nfs"),
    (0x517b, "smb"),
    (0xff53_4d42, "cifs"),
    (0xfe53_4d42, "smb2"),
    (0x0102_1997, "9p"),
    (0x00c3_6400, "ceph"),
    (0x5346_414f, "afs"),
    (0x7375_7245, "coda"),
];

/// The named filesystem kind for an `f_type` with non-unique inodes, or
/// `None`. Pure so the table is unit-testable without such a mount.
pub(crate) fn nonunique_inode_kind(f_type: u64) -> Option<&'static str> {
    NONUNIQUE_INODE_FILESYSTEMS
        .iter()
        .find_map(|(magic, name)| (*magic == f_type).then_some(*name))
}

/// The non-unique-inode kind for a tmpfs mount whose super-options could
/// not be read: shared with gap renderers so the kind match cannot drift
/// from the classifier.
pub(crate) const TMPFS_UNRESOLVED_KIND: &str = "tmpfs-unresolved";

/// The non-unique-inode kind for a tmpfs mount with these super-options
/// (`None` when the mount table could not be read), or `None` when its
/// inode numbers name one file. Pure so every option shape is
/// unit-testable without mounting it.
pub(crate) fn tmpfs_nonunique_kind(super_options: Option<&str>) -> Option<&'static str> {
    // Tmpfs with 64-bit inode numbers is unique; with `inode32` the
    // 32-bit counter wraps and two live files can share a number. An
    // unreadable mount table fails closed. The option is matched as a
    // whole comma-separated token, never a substring. A tmpfs line
    // showing neither token (a kernel built without CONFIG_TMPFS_INODE64,
    // where tmpfs uses 32-bit inode numbers) counts as unique: refusing
    // it would drop every tmpfs object on such kernels, while the
    // collision it risks needs billions of allocations plus an exact
    // pin match.
    match super_options {
        None => Some(TMPFS_UNRESOLVED_KIND),
        Some(options) if options.split(',').any(|token| token == "inode32") => {
            Some("tmpfs-inode32")
        }
        Some(_) => None,
    }
}

/// Decode a userspace `st_dev` word (fstat) into the `(major, minor)`
/// pair mountinfo text renders: the glibc layout, the exact inverse
/// of `libc::makedev`. NEVER [`Device::from_kdev`] here: that decodes
/// raw kernel kdev_t words (BPF/kernel records), and the two layouts
/// agree only for major 0 with minor below 256 — a tmpfs minor at or
/// past 256 would look up the wrong device (see the
/// `device_domains_major_zero_layout_coincidence_is_pinned` guard).
pub(super) fn stat_dev_pair(st_dev: u64) -> Device {
    Device {
        major: u64::from(libc::major(st_dev)),
        minor: u64::from(libc::minor(st_dev)),
    }
}

pub(super) fn filesystem_without_unique_inodes(fd: RawFd) -> Result<Option<&'static str>, String> {
    filesystem_without_unique_inodes_metered(fd, &mut || true)
        .expect("an unmetered classification admits every step")
}

/// [`filesystem_without_unique_inodes`] with every syscall admitted
/// first: `admit()` is asked before the `fstatfs` and, on tmpfs, by the
/// bounded fdinfo and mount-table readers (before each open, each chunk
/// read and each 64 rows examined). `None` is a refusal.
pub(super) fn filesystem_without_unique_inodes_metered(
    fd: RawFd,
    admit: &mut dyn FnMut() -> bool,
) -> Option<Result<Option<&'static str>, String>> {
    let stat = match metered::fstatfs(fd, admit)? {
        Ok(stat) => stat,
        Err(error) => {
            return Some(Err(format!(
                "fstatfs failed while classifying inode uniqueness: {error}"
            )));
        }
    };
    // `f_type` is signed on some ABIs; the magic numbers are 32-bit values.
    #[allow(clippy::unnecessary_cast)]
    let f_type = stat.f_type as u64 & 0xffff_ffff;
    if let Some(kind) = nonunique_inode_kind(f_type) {
        return Some(Ok(Some(kind)));
    }
    if f_type != TMPFS_SUPER_MAGIC {
        return Some(Ok(None));
    }
    // Tmpfs uniqueness is a mount option, not a magic: resolve this fd's
    // mount and read its super-options. Any failure fails closed in the
    // callers, which refuse the join (or the cache entry) on `Err`.
    let mount_id = match metered_find_line(&format!("/proc/self/fdinfo/{fd}"), admit, |line| {
        scopekit_procfs::fdinfo::fdinfo_mnt_id_text(line)
            .ok()
            .map(str::to_owned)
    })? {
        Ok(Some(mount_id)) => mount_id,
        Ok(None) => return Some(Err("fd mount identity is missing".to_string())),
        Err(error) => return Some(Err(format!("reading fd mount identity failed: {error}"))),
    };
    let Ok(mount_id) = mount_id.parse::<u64>() else {
        return Some(Err(format!("invalid fd mount identity {mount_id:?}")));
    };
    let super_options = match metered_find_line("/proc/self/mountinfo", admit, |line| {
        mount_super_options(line, mount_id).map(str::to_owned)
    })? {
        Ok(options) => options,
        Err(error) => return Some(Err(format!("reading mount table failed: {error}"))),
    };
    let super_options = match super_options {
        Some(options) => Some(options),
        // The fd's mount ID names no observer-visible mount: a file
        // opened through a mount-namespace clone (or bind) mount
        // carries the clone's ID while sharing its superblock — and
        // its inode-number space — with the observer-visible mount of
        // the same device. Read that row's super-options instead of
        // failing closed as unresolvable, or the learned pin for a
        // private-mount provider cannot even match itself and its
        // loader note never joins. A genuinely foreign superblock has
        // no same-device row and still misses below.
        None => {
            let stat = match metered::fstat(fd, admit)? {
                Ok(stat) => stat,
                Err(error) => {
                    return Some(Err(format!(
                        "fstat failed while resolving a foreign mount's superblock: {error}"
                    )));
                }
            };
            let device = stat_dev_pair(stat.st_dev as u64);
            match metered_find_line("/proc/self/mountinfo", admit, |line| {
                mount_super_options_for_tmpfs_device(line, device.major, device.minor)
                    .map(str::to_owned)
            })? {
                Ok(options) => options,
                Err(error) => {
                    return Some(Err(format!("reading mount table failed: {error}")));
                }
            }
        }
    };
    Some(Ok(tmpfs_nonunique_kind(super_options.as_deref())))
}

/// The first row of a procfs file that `find` accepts, read through the
/// metered row reader ([`scopekit_procfs::metered::find_line`]): the
/// open with its close, each chunk read and each 64 rows are admitted
/// first; `None` is a refusal, and an over-long row fails closed.
pub(super) fn metered_find_line<T>(
    path: &str,
    admit: &mut dyn FnMut() -> bool,
    find: impl FnMut(&str) -> Option<T>,
) -> Option<Result<Option<T>, String>> {
    scopekit_procfs::metered::find_line(path, admit, find)
        .map(|read| read.map_err(|error| error.to_string()))
}

/// Whether identity decisions may treat this fd's `(st_dev, st_ino)` as
/// naming one file: false on filesystems without unique inode numbers
/// (FUSE, network filesystems, tmpfs mounted `inode32` or whose mount
/// cannot be resolved — a mount-namespace clone or bind mount resolves
/// through the observer-visible mount of the same superblock device)
/// and when the classification itself fails. Fail-closed everywhere
/// it is used.
pub(crate) fn file_inodes_are_unique(file: &std::fs::File) -> bool {
    filesystem_without_unique_inodes(file.as_raw_fd()).is_ok_and(|kind| kind.is_none())
}

/// [`file_inodes_are_unique`] with every syscall admitted first (see
/// [`filesystem_without_unique_inodes_metered`]): `None` when an
/// admission was refused, otherwise the same fail-closed verdict.
pub(crate) fn file_inodes_are_unique_metered(
    file: &std::fs::File,
    admit: &mut dyn FnMut() -> bool,
) -> Option<bool> {
    filesystem_without_unique_inodes_metered(file.as_raw_fd(), admit)
        .map(|verdict| verdict.is_ok_and(|kind| kind.is_none()))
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
        && left.pin == right.pin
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
    same_open_file(left, right)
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
        && left.pin == right.pin
        && !left.sha256.is_empty()
        && left.sha256 == right.sha256
        && same_kernel_file(&left.file, &right.file)
}

pub(super) fn same_kernel_file(left: &std::fs::File, right: &std::fs::File) -> bool {
    #[cfg(test)]
    provider_metadata_read_test::metadata_read();
    match (left.metadata(), right.metadata()) {
        (Ok(left_meta), Ok(right_meta)) => {
            left_meta.dev() == right_meta.dev()
                && left_meta.ino() == right_meta.ino()
                // On filesystems without unique inode numbers (a FUSE
                // daemon serving one number for two files, tmpfs
                // `inode32` after its counter wraps) equal numbers prove
                // nothing, so the pair never counts as one file.
                && file_inodes_are_unique(left)
                && file_inodes_are_unique(right)
        }
        _ => false,
    }
}

pub(super) fn overlay_identity_equal(left: &Entry, right: &Entry) -> bool {
    left.overlay
        && right.overlay
        && left.pin == right.pin
        && !left.sha256.is_empty()
        && left.sha256 == right.sha256
}

pub(super) fn overlay_uncertainty(entry: &Entry, kept: &Entry) -> Skipped {
    Skipped {
        subject: format!("{} ({:?})", entry.path, entry.raw.key),
        reason: format!(
            "mapping {:?} was collapsed onto {:?} by the overlayfs + inode metadata + \
             SHA-256 heuristic, which cannot prove physical identity across overlay \
             instances; calls through a distinct byte-identical instance would not be probed",
            entry.raw.key, kept.raw.key,
        ),
    }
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
    scopekit_identity::file::probe::opened_file_matches_maps(
        file,
        maps_file_key(fd_key),
        maps_file_key(maps_key),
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
/// [`scopekit_identity::file::guard::check_opened_key`]).
pub(crate) fn check_opened_key(
    file: &std::fs::File,
    actual: ObjectKey,
    expected: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> Result<(), String> {
    scopekit_identity::file::guard::check_opened_key(
        file,
        maps_file_key(actual),
        maps_file_key(expected),
        &mut BudgetAdapter(budget),
        &KernelSelfMappingProbe,
    )
}

/// The same comparison where mount resolution is impossible: the kernel's
/// rendering decides splits on any filesystem.
pub(crate) fn check_unresolved_key(
    file: &std::fs::File,
    actual: ObjectKey,
    expected: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> Result<(), String> {
    scopekit_identity::file::guard::check_unresolved_key(
        file,
        maps_file_key(actual),
        maps_file_key(expected),
        &mut BudgetAdapter(budget),
    )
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
    use std::os::fd::AsRawFd as _;
    if mapped.may_retain() {
        return true;
    }
    if mapped.fs_magic != Some(TMPFS_SUPER_MAGIC) {
        return false;
    }
    let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fstatfs` fills `buf` for a valid fd; only read on success.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    let current = unsafe {
        if libc::fstatfs(file.as_raw_fd(), buf.as_mut_ptr()) != 0 {
            return false;
        }
        buf.assume_init().f_type as u64 & 0xffff_ffff
    };
    current == TMPFS_SUPER_MAGIC
        && filesystem_without_unique_inodes(file.as_raw_fd()).is_ok_and(|kind| kind.is_none())
}
