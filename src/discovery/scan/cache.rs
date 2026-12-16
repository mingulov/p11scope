//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs

use super::*;

pub(crate) fn target_layout(abi: ElfAbi) -> LinuxLayout {
    match abi {
        ElfAbi::Lp64 => LinuxLayout::Lp64,
        ElfAbi::Ilp32 => LinuxLayout::Ilp32,
    }
}

pub(crate) fn read_elf_snapshot(
    file: &File,
    budget: &mut CaptureWorkBudget,
) -> Result<ElfSnapshot, String> {
    read_elf_snapshot_with(
        file,
        budget,
        CaptureWorkBudget::check_deadline_now,
        |file, bytes, offset| file.read_at(bytes, offset),
    )
}

pub(super) fn read_elf_snapshot_with(
    file: &File,
    budget: &mut CaptureWorkBudget,
    mut deadline: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
    mut reader: impl FnMut(&File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<ElfSnapshot, String> {
    // v0.8.0: no whole-size gate here. The chunked reads below enforce
    // the per-operation and capture allowances incrementally, so a
    // large object degrades through the I/O ceiling's named gap instead
    // of a size refusal, and memory never exceeds the allowance.
    let mut operation_bytes = 0u64;
    ElfSnapshot::read_with_reader(file, |file, bytes, offset| {
        if let Some(reason) = deadline(budget) {
            return Err(std::io::Error::other(reason));
        }
        let allowed = budget.allowed_io(operation_bytes, bytes.len());
        if allowed == 0 {
            let reason = budget.io_shortfall_reason(operation_bytes);
            return Err(std::io::Error::other(reason));
        }
        let read = reader(file, &mut bytes[..allowed], offset)?;
        // One charging rule for file-content reads: bytes debit the
        // inventory window (the per-operation leg is enforced above),
        // while parsed entries charge work through `spend`. Converting
        // the bytes to collection work here too would double-charge a
        // large snapshot against the small cgroup work allowance.
        budget.record_window_io(read);
        operation_bytes += read as u64;
        Ok(read)
    })
}

pub(super) fn read_raw_scan_facts_budgeted(
    file: &File,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<ElfExportFacts, String> {
    let (
        abi,
        exports,
        excluded_anchor_ranges,
        work_rest,
        getter_present,
        witness_fault,
        rx_segment_proof,
        rx_data_ranges,
    ) = if budget.retained_mapped_identity(file).is_some() {
        let snapshot = read_elf_snapshot(file, budget)?;
        // The snapshot read charged the bytes incrementally; spend
        // the table entries before the parse and the remainder after.
        let pre_entries = snapshot.table_bounds().table_entries();
        if pre_entries > 0 {
            budget.spend(pre_entries).map_err(str::to_string)?;
        }
        let facts = snapshot.raw_scan_facts(wanted)?;
        (
            facts.abi,
            facts.exports,
            facts.excluded_anchor_ranges,
            facts.work_units.saturating_sub(pre_entries),
            facts.getter_present,
            facts.witness_fault,
            facts.rx_segment_proof,
            facts.rx_data_ranges,
        )
    } else {
        // Both policies bound the tables before the parse and debit
        // the remainder after; no whole-file gate is introduced for
        // sparse objects.
        if matches!(budget.policy(), DiscoveryPolicy::Inventory(_))
            && !budget.pass_owner_ref().has_active_scan()
        {
            return Err("read failed: inventory discovery requires an active scan".into());
        }
        // The header probe refuses over-cap header tables with the named
        // gap before any mapping, charging only the probe bytes it read.
        // Spans are only sized there; they refuse here, against the whole
        // production window the walk would be charged to — never a fixed
        // per-span cap, and never the remaining bytes (a refusal cached
        // under a drained window would skip a real file later). The
        // refusal charges only the probe and caches per object, so a
        // later object in the same pass still scans.
        let (gated, probe_bytes) = p11scope_manifest::elf::read_table_bounds(file);
        let bounds = match gated {
            Ok(bounds) => bounds,
            Err(reason) => {
                budget.record_io(usize::try_from(probe_bytes).unwrap_or(usize::MAX));
                return Err(reason);
            }
        };
        let window_bytes = match budget.policy() {
            DiscoveryPolicy::Inventory(_) => INVENTORY_WINDOW_IO_BYTES,
            DiscoveryPolicy::DetailedLegacy => DETAILED_CAPTURE_IO_BYTES,
        };
        if let Some(reason) = bounds.span_refusal(window_bytes) {
            budget.record_io(usize::try_from(probe_bytes).unwrap_or(usize::MAX));
            return Err(reason);
        }
        let pre_bytes = bounds.table_bytes();
        if pre_bytes > 0 {
            debit_window_io(budget, pre_bytes)?;
        }
        let pre_entries = bounds.table_entries();
        if pre_entries > 0 {
            budget.spend(pre_entries).map_err(str::to_string)?;
        }
        let facts = p11scope_manifest::elf::read_raw_scan_facts_bounded(file, wanted, u64::MAX)?;
        debit_window_io(budget, facts.structural_bytes.saturating_sub(pre_bytes))?;
        (
            facts.abi,
            facts.exports,
            facts.excluded_anchor_ranges,
            facts.work_units.saturating_sub(pre_entries),
            facts.getter_present,
            facts.witness_fault,
            facts.rx_segment_proof,
            facts.rx_data_ranges,
        )
    };
    budget.spend(work_rest).map_err(str::to_string)?;
    if let Some(reason) = budget.check_deadline_now() {
        return Err(reason.into());
    }
    Ok(ElfExportFacts {
        abi,
        exports,
        getter_present,
        witness_fault,
        rx_segment_proof,
        rx_data_ranges,
        excluded_anchor_ranges,
    })
}

/// The cached inspection of one file: exactly what `inspect_file_with_reader`
/// returns. Only the digest-sized result is kept, never the file bytes.
pub(crate) type InspectedFile = InspectedObject;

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
        magic == p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC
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
    pub(super) mount_ns: (u64, u64),
    pub(super) maps_device: Device,
    pub(super) maps_inode: u64,
    pub(super) pin: Pin,
    pub(super) fd_dev: u64,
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
pub(super) fn preopen_target_fs(path: &std::path::Path) -> Option<(Option<u64>, bool)> {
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
pub(super) fn preopen_same_mount_ns(view: &ProcessView) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let retained = view.mount_namespace();
    std::fs::metadata("/proc/self/ns/mnt")
        .is_ok_and(|current| current.dev() == retained.device && current.ino() == retained.inode)
}

/// Whether two root paths name the same directory: the `(dev, ino)`
/// comparison behind the same-root consult gate. Unreadable means
/// different (fail closed).
pub(super) fn preopen_roots_match(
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
pub(super) fn preopen_same_root(view: &ProcessView) -> bool {
    preopen_roots_match(
        std::path::Path::new("/proc/self/root"),
        std::path::Path::new(&format!("/proc/{}/root", view.pid())),
    )
}

/// Whether the pre-open consult is forced on (tests only; production
/// reads the thread-local default of false).
pub(super) fn preopen_consult_forced() -> bool {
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
pub(super) fn preopen_group_single_path(group: &[&MapEntry], map_index: &MapIndex<'_>) -> bool {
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
pub(super) fn preopen_call_site_eligible(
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
pub(super) fn preopen_should_store(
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
pub(super) enum PreopenConsult {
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
pub(super) fn preopen_consult(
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

/// The digest-sized facts one ELF contributes to every scan: its ABI plus the
/// `(name, file offset)` exports matching the capture's hook names. File-derived
/// only — safe to share across views the way the raw snapshot never is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ElfExportFacts {
    pub(crate) abi: ElfAbi,
    pub(crate) exports: Vec<(String, u64)>,
    /// A 3.x interface getter name appears among the image's dynamic
    /// symbols in any symbol type, including non-definitions absent from
    /// `exports` (see `RawScanElfFacts`).
    pub(crate) getter_present: bool,
    /// Sticky: the exports walk skipped a symbol, so `exports` may be
    /// incomplete (see `RawScanElfFacts`).
    pub(crate) witness_fault: bool,
    /// What the file's ELF structure proves about its executable
    /// bytes (see `RawScanElfFacts`): any verdict other than
    /// `CodeOnly` is examined or files the not-scanned RX gap, never
    /// verified absence.
    pub(crate) rx_segment_proof: RxSegmentProof,
    /// Described file-backed data ranges inside executable file
    /// bytes (see `RawScanElfFacts`): non-empty only for `HoldsData`.
    /// The scan reads these at their mapped addresses with the
    /// mapping reader and decodes them like swept bytes.
    pub(crate) rx_data_ranges: Vec<(u64, u64)>,
    pub(crate) excluded_anchor_ranges: Vec<(u64, u64)>,
}

/// Identity of one dynamic loader file whose ELF facts loader arming read: the
/// opened descriptor's own `st_dev` plus its `(ino, size, ctime)` pin. Both
/// the reading and the reusing side key on `fstat` of an opened descriptor,
/// so the comparison is like-for-like; any change to the file moves its
/// ctime and misses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct LoaderFactsKey {
    pub(crate) device: u64,
    pub(crate) pin: Pin,
}

/// The file-derived facts loader arming and its revalidation take from one
/// dynamic loader ELF: its ABI, its executable `_dl_debug_state` hook and its
/// `r_state` address, each with the exact decode error the snapshot gave.
/// Only these few words are kept, never the file bytes. Nothing here comes
/// from a target process, so the facts are safe to share across views the
/// way the scan's export facts are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoaderElfFacts {
    pub(crate) abi: ElfAbi,
    pub(crate) hook: Result<Option<SymbolFact>, String>,
    pub(crate) state_address: Result<Option<u64>, String>,
}

pub(super) fn loader_cache_bytes(key: &LoaderFactsKey, value: &LoaderElfFacts) -> u64 {
    let dynamic = value
        .hook
        .as_ref()
        .err()
        .map_or(0, String::len)
        .saturating_add(value.state_address.as_ref().err().map_or(0, String::len));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(dynamic),
    )
    .unwrap_or(u64::MAX)
}

pub(super) fn inspected_cache_bytes(key: &InspectedFileKey, value: &InspectedFile) -> u64 {
    let dynamic = value
        .identity
        .value
        .as_ref()
        .map_or(0, String::len)
        .saturating_add(value.identity.sha256.as_ref().map_or(0, String::len))
        .saturating_add(value.identity.note.as_ref().map_or(0, String::len))
        .saturating_add(
            value
                .executable_ranges
                .len()
                .saturating_mul(std::mem::size_of::<(u64, u64)>()),
        )
        .saturating_add(value.exports.iter().fold(0usize, |bytes, (name, _)| {
            bytes
                .saturating_add(name.len())
                .saturating_add(std::mem::size_of::<(String, u64)>())
        }));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(dynamic),
    )
    .unwrap_or(u64::MAX)
}

pub(super) fn table_refusal_cache_bytes(key: &InspectedFileKey, value: &str) -> u64 {
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(value.len()),
    )
    .unwrap_or(u64::MAX)
}

pub(super) fn export_cache_bytes(key: &InspectedFileKey, value: &ElfExportFacts) -> u64 {
    let dynamic = value
        .exports
        .iter()
        .fold(0usize, |bytes, (name, _)| bytes.saturating_add(name.len()));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(
                value
                    .exports
                    .len()
                    .saturating_mul(std::mem::size_of::<(String, u64)>()),
            )
            .saturating_add(dynamic)
            .saturating_add(
                value
                    .excluded_anchor_ranges
                    .len()
                    .saturating_add(value.rx_data_ranges.len())
                    .saturating_mul(std::mem::size_of::<(u64, u64)>()),
            ),
    )
    .unwrap_or(u64::MAX)
}

/// Retained bytes of one pre-open entry: same accounting as the export
/// facts, under the pre-open key.
pub(super) fn preopen_cache_bytes(key: &PreopenFileKey, value: &PreopenEntry) -> u64 {
    let dynamic = value
        .facts
        .exports
        .iter()
        .fold(0usize, |bytes, (name, _)| bytes.saturating_add(name.len()));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(
                value
                    .facts
                    .exports
                    .len()
                    .saturating_mul(std::mem::size_of::<(String, u64)>()),
            )
            .saturating_add(dynamic)
            .saturating_add(
                value
                    .facts
                    .excluded_anchor_ranges
                    .len()
                    .saturating_add(value.facts.rx_data_ranges.len())
                    .saturating_mul(std::mem::size_of::<(u64, u64)>()),
            ),
    )
    .unwrap_or(u64::MAX)
}

/// File-derived facts one inventory pass retains for its successor: the
/// inspection, export facts, table-cap refusal and loader facts read from
/// opened files. Every map is keyed by the opened file's identity and its
/// `(ino, size, ctime)` pin (the loader map by its own descriptor pin), so
/// an unchanged file costs no reads on the next pass while a changed file
/// misses and is read again. Nothing here comes from a target process or
/// from a generation-scoped view, so the facts stay valid in a later pass
/// of the same run; the engine budget used for native-owner scans keeps
/// its caches across passes, while the `--system` deep-scan collector
/// starts each pass with a fresh budget. Byte accounting shares the one
/// retained-cache ceiling the budget already enforces, and an insertion
/// reclaims a carried entry this pass did not touch rather than pinning
/// a full map on dead keys. The producing pass's touched keys travel with
/// the bundle, so the next pass reclaims an entry dead in both passes
/// before one a later member may still reach.
#[derive(Debug, Default)]
pub(crate) struct RetainedFileFacts {
    pub(super) inspected_files: BTreeMap<InspectedFileKey, InspectedFile>,
    pub(super) elf_export_facts: BTreeMap<InspectedFileKey, ElfExportFacts>,
    pub(super) table_cap_refusals: BTreeMap<InspectedFileKey, String>,
    pub(super) loader_elf_facts: BTreeMap<LoaderFactsKey, LoaderElfFacts>,
    pub(super) preopen_file_facts: BTreeMap<PreopenFileKey, PreopenEntry>,
    /// Resumable per-object decode cursors: unfinished work continues
    /// next pass from its frontier instead of restarting, and completed
    /// objects re-emit their cached tables at ~zero work while they
    /// validate unchanged. Keyed by file identity plus the target
    /// generation; anything else misses and scans fresh.
    pub(super) decode_cursors: super::scan_pass::DecodeCursorStore,
    pub(super) retained_cache_bytes: u64,
    /// Keys the producing pass looked up or inserted. A later pass that
    /// has not reached one of these entries yet must not reclaim it ahead
    /// of an entry dead in both passes.
    pub(super) touched_inspected_files: BTreeSet<InspectedFileKey>,
    pub(super) touched_loader_elf_facts: BTreeSet<LoaderFactsKey>,
    pub(super) touched_preopen_files: BTreeSet<PreopenFileKey>,
}

/// The accounted bytes of the five file-fact maps, recomputed from the
/// entries themselves. Install re-derives the carried counter with it, and
/// twins pin eviction accounting against it.
pub(super) fn file_fact_bytes(
    inspected_files: &BTreeMap<InspectedFileKey, InspectedFile>,
    elf_export_facts: &BTreeMap<InspectedFileKey, ElfExportFacts>,
    table_cap_refusals: &BTreeMap<InspectedFileKey, String>,
    loader_elf_facts: &BTreeMap<LoaderFactsKey, LoaderElfFacts>,
    preopen_file_facts: &BTreeMap<PreopenFileKey, PreopenEntry>,
) -> u64 {
    let inspected = inspected_files.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(inspected_cache_bytes(key, value))
    });
    let exports = elf_export_facts.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(export_cache_bytes(key, value))
    });
    let refusals = table_cap_refusals.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(table_refusal_cache_bytes(key, value))
    });
    let loaders = loader_elf_facts.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(loader_cache_bytes(key, value))
    });
    let preopen = preopen_file_facts.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(preopen_cache_bytes(key, value))
    });
    inspected
        .saturating_add(exports)
        .saturating_add(refusals)
        .saturating_add(loaders)
        .saturating_add(preopen)
}

impl RetainedFileFacts {
    #[cfg(test)]
    pub(crate) fn counts(&self) -> RetainedFileCounts {
        RetainedFileCounts {
            inspection: self.inspected_files.len(),
            export: self.elf_export_facts.len(),
            refusal: self.table_cap_refusals.len(),
            loader: self.loader_elf_facts.len(),
            preopen: self.preopen_file_facts.len(),
            bytes: self.retained_cache_bytes,
        }
    }

    /// Test-only: whether the carried byte counter equals its entries
    /// (the invariant the next install asserts).
    #[cfg(test)]
    pub(crate) fn bytes_match_entries_for_test(&self) -> bool {
        self.retained_cache_bytes
            == file_fact_bytes(
                &self.inspected_files,
                &self.elf_export_facts,
                &self.table_cap_refusals,
                &self.loader_elf_facts,
                &self.preopen_file_facts,
            )
            .saturating_add(decode_cursor_bytes_total(&self.decode_cursors))
    }

    #[cfg(test)]
    pub(crate) fn cursor_counts(&self) -> CursorCounts {
        CursorCounts {
            cursors: self.decode_cursors.len(),
            unfinished: self
                .decode_cursors
                .values()
                .filter(|cursor| !cursor.complete)
                .count(),
        }
    }

    /// Test-only: the `(pid, start_time)` of every remembered resume
    /// history pair.
    #[cfg(test)]
    pub(crate) fn resume_history_pairs_for_test(&self) -> Vec<(u32, u64)> {
        self.decode_cursors.history_generations_for_test()
    }

    /// Test-only: every carried decode cursor with its key, so twins can
    /// assert frontiers, cached rows and completeness pass by pass.
    #[cfg(test)]
    pub(crate) fn decode_cursors_for_test(&self) -> Vec<(DecodeCursorKey, DecodeCursor)> {
        self.decode_cursors
            .iter()
            .map(|(key, cursor)| (key.clone(), cursor.clone()))
            .collect()
    }

    /// Test-only: a carried bundle whose snapshot resume history refused
    /// one unfinished record, built through the production budget path:
    /// the full cursor cap of unfinished cursors (fake pids), one pid's
    /// cursor dropped from the live map (its history pair stays), then a
    /// new unfinished record that fits the map but not the history.
    #[cfg(test)]
    pub(crate) fn saturated_resume_history_for_test() -> Self {
        let file = std::fs::File::open("/bin/sh").unwrap();
        let pin = super::identity::pin_of(&file).unwrap();
        let key = |pid: u32| DecodeCursorKey {
            pid,
            start_time: 9,
            file: InspectedFileKey {
                device: Device { major: 8, minor: 1 },
                inode: 11,
                pin,
                fd_dev: 7,
            },
            exec: None,
        };
        let cursor = || DecodeCursor {
            fingerprint: Vec::new(),
            tables: super::scan_pass::SweepFrontier {
                snapshot: 0,
                word: 1,
            },
            interfaces: super::scan_pass::SweepFrontier {
                snapshot: 0,
                word: 0,
            },
            tables_reprove_below: None,
            anchors: None,
            cached_tables: Vec::new(),
            cached_interfaces: Vec::new(),
            unlinked: Vec::new(),
            targets: Vec::new(),
            complete: false,
            validated: false,
            rx_examined: false,
            seq: 0,
        };
        let mut budget =
            CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
        for index in 0..super::scan_pass::MAX_DECODE_CURSORS as u32 {
            assert!(budget.record_decode_cursor(key(4_000_000 + index), cursor()));
        }
        budget.drop_decode_cursors_for_pid(4_000_000);
        assert!(budget.record_decode_cursor(key(4_100_000), cursor()));
        budget.take_retained_file_facts()
    }

    /// Entries a departed-generation prune over this bundle visits
    /// (every cursor plus every resume-history entry its forget walks):
    /// what the caller charges for it.
    pub(crate) fn decode_prune_extent(&self) -> usize {
        self.decode_cursors.prune_extent()
    }

    /// Drop every unfinished decode cursor of a generation `departed`
    /// proves gone, and the resume-history pairs `history` selects,
    /// keeping the shared retained-byte account exact. Returns what the
    /// prune removed, including the per-generation object counts the
    /// caller names its unfinished scans from, and the entries it
    /// visited.
    pub(crate) fn drop_departed_decode_generations(
        &mut self,
        departed: &mut dyn FnMut(u32, u64) -> bool,
        history: super::scan_pass::HistoryPrune,
    ) -> super::scan_pass::DepartedPruneOutcome {
        let outcome = self
            .decode_cursors
            .drop_departed_generations(departed, history);
        self.retained_cache_bytes = self
            .retained_cache_bytes
            .saturating_sub(outcome.freed_bytes);
        outcome
    }

    /// Whether the carried bundle holds any decode cursor: a bundle
    /// without cursors keeps the legacy collection-gap verdict path
    /// verbatim, so single-shot postures never see the progress states.
    pub(crate) fn has_decode_cursors(&self) -> bool {
        !self.decode_cursors.is_empty()
    }

    /// This pass's snapshot resume summary, kept by the cursor store
    /// where each cursor was recorded: whether any cursor is unfinished,
    /// whether the pass's progress rose past covered ground, and the
    /// run's history capacity refusals. `O(1)`: publication never
    /// revisits the carried cursors.
    pub(crate) fn resume_observation(&self) -> super::scan_pass::ResumeObservation {
        self.decode_cursors.resume_observation()
    }

    /// `(done, total, tables)` over the whole carried bundle: completed
    /// objects, cursor-known objects, and cached tables decoded so far.
    /// `None` when no cursor is unfinished (no live in-progress gap to
    /// name). Totals only — per-view wording stays with the scan. `O(1)`:
    /// the store keeps the totals incrementally.
    pub(crate) fn scan_progress_totals(&self) -> Option<(usize, usize, usize)> {
        self.decode_cursors.progress_totals()
    }
}

/// Accounted bytes of the carried decode-cursor map. Kept separate from
/// [`file_fact_bytes`] so the file-map twins keep their shape.
pub(super) fn decode_cursor_bytes_total(cursors: &BTreeMap<DecodeCursorKey, DecodeCursor>) -> u64 {
    cursors.iter().fold(0u64, |bytes, (key, cursor)| {
        bytes.saturating_add(super::scan_pass::decode_cursor_bytes(key, cursor))
    })
}

/// End-of-view continuation naming: while the view holds unfinished
/// cursors, drop its raw pass-budget stops (they continue next pass)
/// and return the in-progress gap to push; without unfinished cursors
/// every gap stays verbatim (`None`), so a stall keeps its exact raw
/// wording. Runs after the bracket validation, so compositions name
/// through the same rule as take sites and spend failures.
pub(super) fn continued_view_gap(
    skipped: &mut Vec<Skipped>,
    budget: &CaptureWorkBudget,
    pid: u32,
    start_time: Option<u64>,
) -> Option<(String, String)> {
    let gap = budget.view_in_progress_gap(pid, start_time)?;
    skipped.retain(|skip| scan_stop_kind(&skip.reason, Some(pid)).is_none());
    Some(gap)
}

/// Capture-path (DetailedLegacy) retained file-cache ceilings. A long
/// `--system` capture scans thousands of distinct files (build artifacts,
/// browser components, churn binaries across mount namespaces) and must not
/// retain every file's inspection facts and export list forever: without
/// these ceilings every distinct scanned file stayed cached without bound
/// (failing tests admitted 4096 entries / ~206 MB of accounted cache before
/// the ceilings refused). Sized above the inventory ceilings for capture's
/// wider file population and longer horizons; the hot rescan set (provider,
/// loaders, system libraries — dozens of files, single-digit MiB) fits with
/// wide margin, while the cold single-scan tail is refused. Callers ignore
/// the refusal signal and proceed with the just-read value, so refusal only
/// costs re-read I/O on a later miss, never coverage. The loader map shares
/// the export ceiling.
pub(crate) const CAPTURE_INSPECTION_CACHE_ENTRIES: usize = 1024;

pub(crate) const CAPTURE_EXPORT_CACHE_ENTRIES: usize = 1024;

pub(crate) const CAPTURE_RETAINED_CACHE_BYTES: u64 = 64 << 20;

/// Whether one file-fact insertion fits: the entry ceiling applies only to
/// a new key, the byte ceiling to the resulting accounted total.
pub(super) fn cache_admits(
    retained_cache_bytes: u64,
    old_bytes: Option<u64>,
    new_bytes: u64,
    entries: usize,
    entry_limit: Option<usize>,
    byte_limit: u64,
) -> bool {
    if old_bytes.is_none() && entry_limit.is_some_and(|limit| entries >= limit) {
        return false;
    }
    retained_cache_bytes
        .checked_sub(old_bytes.unwrap_or(0))
        .and_then(|bytes| bytes.checked_add(new_bytes))
        .is_some_and(|bytes| bytes <= byte_limit)
}

/// Drop one carried entry this pass did not touch, preferring one the
/// previous pass also did not touch, and return its accounted bytes.
/// Entries the current pass looked up or inserted are never candidates,
/// so a pass that stops early keeps what it used. A key only the previous
/// pass used is still dead for this pass, but a member walked later may
/// still reach it, so it is reclaimed only when no key is dead in both
/// passes. Deterministic `BTreeMap` order with the key as the tie-breaker.
pub(super) fn evict_untouched<K, V>(
    map: &mut BTreeMap<K, V>,
    touched: &BTreeSet<K>,
    touched_previous: &BTreeSet<K>,
    bytes_of: &impl Fn(&K, &V) -> u64,
) -> Option<u64>
where
    K: Ord + Clone,
{
    let key = map
        .keys()
        .find(|key| !touched.contains(*key) && !touched_previous.contains(*key))
        .or_else(|| map.keys().find(|key| !touched.contains(*key)))
        .cloned()?;
    let value = map.remove(&key)?;
    Some(bytes_of(&key, &value))
}

/// One file-fact map's touch bookkeeping: keys this pass used and keys
/// the previous pass used. Reclamation never takes a current key, and it
/// prefers a key the previous pass did not use either.
pub(super) struct TouchedKeys<'a, K> {
    pub(super) current: &'a mut BTreeSet<K>,
    pub(super) previous: &'a BTreeSet<K>,
}

/// One file-fact map's insertion accounting: the shared byte counter and
/// this map's ceilings. `retain` keeps the counter exact across an
/// eviction by subtracting the reclaimed entry's accounted bytes.
pub(super) struct FileFactRetention<'a> {
    pub(super) retained_cache_bytes: &'a mut u64,
    #[cfg(test)]
    pub(super) eviction_scans: &'a mut u64,
    pub(super) byte_limit: u64,
    pub(super) entry_limit: Option<usize>,
    pub(super) carries_file_facts: bool,
}

impl FileFactRetention<'_> {
    /// Whether evicting every entry this pass did not touch could admit
    /// the insertion: the entry dimension must have room afterwards, and
    /// the reclaimed bytes must cover the byte shortfall. Checked before
    /// the first eviction so a refusal never destroys a carried entry for
    /// nothing.
    pub(super) fn eviction_can_admit<K, V>(
        &self,
        map: &BTreeMap<K, V>,
        touched: &BTreeSet<K>,
        key: &K,
        old_bytes: Option<u64>,
        new_bytes: u64,
        bytes_of: &impl Fn(&K, &V) -> u64,
    ) -> bool
    where
        K: Ord,
    {
        let mut untouched_entries = 0usize;
        let mut untouched_bytes = 0u64;
        for (candidate, value) in map {
            if touched.contains(candidate) {
                continue;
            }
            untouched_entries = untouched_entries.saturating_add(1);
            untouched_bytes = untouched_bytes.saturating_add(bytes_of(candidate, value));
        }
        let old_bytes_kept = match old_bytes {
            Some(old) if touched.contains(key) => old,
            _ => 0,
        };
        let entries_after = map
            .len()
            .saturating_sub(untouched_entries)
            .saturating_add(usize::from(old_bytes.is_none() || !touched.contains(key)));
        let entries_fit = self.entry_limit.is_none_or(|limit| entries_after <= limit);
        let bytes_after = self
            .retained_cache_bytes
            .saturating_sub(untouched_bytes)
            .saturating_sub(old_bytes_kept)
            .saturating_add(new_bytes);
        entries_fit && bytes_after <= self.byte_limit
    }

    pub(super) fn retain<K, V>(
        &mut self,
        map: &mut BTreeMap<K, V>,
        touched: TouchedKeys<'_, K>,
        key: K,
        value: V,
        bytes: u64,
        bytes_of: impl Fn(&K, &V) -> u64,
    ) -> bool
    where
        K: Ord + Clone,
    {
        let mut old_bytes = map.get(&key).map(|old| bytes_of(&key, old));
        if !cache_admits(
            *self.retained_cache_bytes,
            old_bytes,
            bytes,
            map.len(),
            self.entry_limit,
            self.byte_limit,
        ) {
            // Every entry in a budget that never carried facts was
            // inserted by this pass and is therefore touched, so no
            // eviction can help; keep the O(1) refusal.
            if !self.carries_file_facts {
                return false;
            }
            #[cfg(test)]
            {
                *self.eviction_scans = self.eviction_scans.saturating_add(1);
            }
            if !self.eviction_can_admit(map, touched.current, &key, old_bytes, bytes, &bytes_of) {
                return false;
            }
            loop {
                let Some(freed) =
                    evict_untouched(map, touched.current, touched.previous, &bytes_of)
                else {
                    return false;
                };
                *self.retained_cache_bytes = self.retained_cache_bytes.saturating_sub(freed);
                old_bytes = map.get(&key).map(|old| bytes_of(&key, old));
                if cache_admits(
                    *self.retained_cache_bytes,
                    old_bytes,
                    bytes,
                    map.len(),
                    self.entry_limit,
                    self.byte_limit,
                ) {
                    break;
                }
            }
        }
        let old = map
            .insert(key.clone(), value)
            .map_or(0, |old| bytes_of(&key, &old));
        *self.retained_cache_bytes = self
            .retained_cache_bytes
            .saturating_sub(old)
            .saturating_add(bytes);
        touched.current.insert(key);
        true
    }
}

/// The outcome of re-reading one cached table's extent for a replay.
pub(super) enum ReplayRead {
    /// The whole declared extent, read from current memory.
    Bytes(Vec<u8>),
    /// The cached row names no layout: it can never re-prove.
    Divergent,
    /// A failed read, or a short one that stops before the table's
    /// complete legacy prefix: no complete span was checked.
    Unavailable,
    /// The pass stop or the charge refused the read: nothing was read.
    Refused,
}

/// Re-read one cached table's full declared extent from current
/// memory: one metered positioned read, admitted by a stop poll and one
/// charged unit. A 3.x table whose declared extension is unmapped (a
/// short read that still covers the complete 68-slot legacy prefix)
/// yields that prefix alone when the cached row is itself no wider than
/// the prefix: the re-decode re-proves the prefix with no extension
/// claim. A wider cached row, a full row or a tail refutation needs the
/// declared extent; without it the read is unavailable and the cursor
/// waits with its rows unchanged.
pub(super) fn reread_table_extent(
    layout: LinuxLayout,
    table: &ScannedTable,
    mem: &impl ScanMemory,
    budget: &mut CaptureWorkBudget,
) -> ReplayRead {
    let version_word = u64::from(table.version.0) | (u64::from(table.version.1) << 8);
    let Some((_, spans, _)) = spans_for(version_word) else {
        return ReplayRead::Divergent;
    };
    let Some(len) = span_bytes(layout, spans) else {
        return ReplayRead::Divergent;
    };
    let mut extent = vec![0u8; len];
    let read = match mem.replay_read_at(&mut extent, table.address, &mut || {
        budget.stopped_now().is_none() && budget.spend(1).is_ok()
    }) {
        None => return ReplayRead::Refused,
        Some(Ok(read)) => read.min(len),
        Some(Err(_)) => return ReplayRead::Unavailable,
    };
    // Every byte the kernel returned is charged once, before the extent
    // is classified.
    budget.record_io(read);
    let kept = if read == len {
        len
    } else {
        match exact_legacy_prefix_bytes(&extent[..read], layout) {
            // Only a cached row no wider than the legacy prefix can be
            // re-proved from it: an unread tail proves nothing about a
            // wider cached row's tail entries, so that row waits.
            Some(prefix) if prefix <= read && table.decoded_slot_count() <= LEGACY_PREFIX_SLOTS => {
                prefix
            }
            _ => return ReplayRead::Unavailable,
        }
    };
    extent.truncate(kept);
    ReplayRead::Bytes(extent)
}

/// Re-decode one re-read table extent under the sweep's rules: the
/// fresh row the replay comparisons confirm against the cached row.
pub(super) fn decode_reread_table_extent(
    layout: LinuxLayout,
    address: u64,
    extent: &[u8],
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> Result<Option<ScannedTable>, ()> {
    decode_candidate(
        layout,
        extent,
        0,
        address,
        maps,
        budget,
        DecodeContext {
            runtime_view: None,
            strict_tail: true,
        },
    )
    .map(|decoded| decoded.map(|(fresh, _)| fresh))
}

/// The row one cached table carries after re-proof against a fresh
/// re-decode, or `None` when the row must rescan. A stale refutation
/// proof — a cached proof the fresh decode no longer reproduces —
/// never publishes: same-entries rows carry with the proof cleared,
/// while a stale proof beside changed entries rescans to the fresh
/// truth (a one-time step-up, never an oscillation). Every other
/// shape carries cached exactly on equality or genuine prefix
/// extension (matching what the sweep re-decodes, so resume stays
/// coherent); a divergent or shorter fresh row (a same-path exec, a
/// writable-byte mutation, an anchor-recovered row the direct decoder
/// rejects) rescans.
pub(super) fn carried_replay_row(
    cached: &ScannedTable,
    fresh: &ScannedTable,
) -> Option<ScannedTable> {
    if cached.extension_impossible && !fresh.extension_impossible {
        if fresh == cached {
            let mut carried = cached.clone();
            carried.extension_impossible = false;
            return Some(carried);
        } else {
            return None;
        }
    }
    if fresh == cached || table_prefix_compatible(cached, fresh) {
        return Some(cached.clone());
    }
    None
}

/// Re-prove one cached table against a re-read extent: re-decode under
/// the sweep's rules and confirm against the cached row (see
/// [`carried_replay_row`]). `None` on any short decode, refusal, stop
/// or divergence fails the replay into a fresh rescan.
pub(super) fn reprove_cached_table(
    layout: LinuxLayout,
    table: &ScannedTable,
    extent: &[u8],
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> ReplayProof {
    match decode_reread_table_extent(layout, table.address, extent, maps, budget) {
        Err(()) => ReplayProof::Refused,
        Ok(fresh) => fresh
            .and_then(|fresh| carried_replay_row(table, &fresh))
            .map_or(ReplayProof::Divergent, ReplayProof::Carried),
    }
}

/// The outcome of re-proving one re-read table against its cached row.
pub(super) enum ReplayProof {
    /// The row to carry.
    Carried(ScannedTable),
    /// The fresh decode differs: the row must rescan.
    Divergent,
    /// An admission (a stop, the work charge, a retained table key)
    /// refused the re-decode: nothing was compared.
    Refused,
}

/// Whether the cached row is a strict `known_prefix` of the fresh
/// decode: same version, address and file offset, and every cached
/// entry, null hole and unpinned record re-decoded identically at
/// the head of the fresh row. Publication flags stay ignored like
/// in `PartialEq` (monotonic observation, not identity).
pub(super) fn table_prefix_compatible(cached: &ScannedTable, fresh: &ScannedTable) -> bool {
    cached.walk == "known_prefix"
        && cached.version == fresh.version
        && cached.address == fresh.address
        && cached.file_offset == fresh.file_offset
        && fresh.entries.starts_with(&cached.entries)
        && fresh.null_entries.starts_with(&cached.null_entries)
        && fresh.unpinned.starts_with(&cached.unpinned)
}

/// Reconcile split-pass table decodes exactly like one roomy pass's
/// overlap elimination: exact duplicates collapse to their first
/// occurrence; validated shapes outrank export-anchored recovery;
/// within one evidence class the longest nonoverlapping match wins;
/// same-start pairs coexist (an anchored extension retains additional
/// targets alongside the stronger prefix proof). Returns the kept
/// tables in address order plus, per input position, the kept index
/// or `None` when dropped, so interfaces re-link onto the final list.
pub(super) fn reconcile_resumed_tables(
    cached: Vec<ScannedTable>,
    new: Vec<ScannedTable>,
    layout: LinuxLayout,
) -> (Vec<ScannedTable>, Vec<Option<usize>>) {
    let width = layout.word_bytes();
    let extent = |table: &ScannedTable| {
        table_bytes(layout, table.decoded_slot_count()).unwrap_or(
            table
                .decoded_slot_count()
                .saturating_add(1)
                .saturating_mul(width),
        )
    };
    let total = cached.len().saturating_add(new.len());
    let mut unique: Vec<(usize, ScannedTable)> = Vec::new();
    for (position, table) in cached.into_iter().chain(new).enumerate() {
        if !unique.iter().any(|(_, kept)| kept == &table) {
            unique.push((position, table));
        }
    }
    // Roomy order: validated desc, length desc, address asc (input
    // position breaks the rest deterministically).
    unique.sort_by(|a, b| {
        let rank = |table: &ScannedTable| (table.walk != "known_prefix", extent(table));
        rank(&b.1)
            .cmp(&rank(&a.1))
            .then(a.1.address.cmp(&b.1.address))
            .then(a.0.cmp(&b.0))
    });
    let mut kept: Vec<(usize, usize, ScannedTable)> = Vec::new();
    for (position, table) in unique {
        let len = extent(&table);
        let overlaps = kept.iter().any(|(_, kept_len, kept)| {
            table.address != kept.address
                && table.address < kept.address.saturating_add(*kept_len as u64)
                && kept.address < table.address.saturating_add(len as u64)
        });
        if !overlaps {
            kept.push((position, len, table));
        }
    }
    kept.sort_by_key(|(_, _, table)| table.address);
    let mut index_map: Vec<Option<usize>> = vec![None; total];
    let mut tables = Vec::with_capacity(kept.len());
    for (kept_index, (position, _, table)) in kept.into_iter().enumerate() {
        index_map[position] = Some(kept_index);
        tables.push(table);
    }
    (tables, index_map)
}

/// Merge split-pass table decodes and re-link interfaces onto the
/// reconciled list: a dropped table's interfaces keep their triple
/// evidence with no table link.
pub(super) fn merge_resumed_module_tables(
    cached_tables: Vec<ScannedTable>,
    new_tables: Vec<ScannedTable>,
    interfaces: &mut [ScannedInterface],
    layout: LinuxLayout,
) -> Vec<ScannedTable> {
    let (tables, index_map) = reconcile_resumed_tables(cached_tables, new_tables, layout);
    for interface in interfaces.iter_mut() {
        interface.table = interface
            .table
            .and_then(|index| index_map.get(index).copied().flatten());
    }
    tables
}

/// Link carried interface-triple hints against this pass's final
/// tables: each address is re-read from current memory (charged) and
/// admitted through the one shared rule, so links are proven from
/// current bytes, never replayed. Triples whose target is still
/// unknown, whose read fails transiently, or whose admission refuses
/// stay carried for a later pass; triples the fresh sweep already
/// decoded are skipped as repeats. Returns the still-unlinked
/// addresses plus whether name reads hit I/O exhaustion.
#[allow(clippy::too_many_arguments)]
pub(super) fn link_carried_triples(
    layout: LinuxLayout,
    mem: &impl ScanMemory,
    tables: &[ScannedTable],
    interfaces: &mut Vec<ScannedInterface>,
    maps: &MapIndex<'_>,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    runtime_view: Option<ProcessViewId>,
    candidates: Vec<u64>,
    skipped: &mut Vec<Skipped>,
    module_path: &str,
) -> (Vec<u64>, bool) {
    if candidates.is_empty() {
        return (Vec::new(), false);
    }
    let width = layout.word_bytes();
    let interface = layout.interface();
    let by_address: HashMap<u64, usize> =
        tables
            .iter()
            .enumerate()
            .fold(HashMap::new(), |mut by_address, (index, table)| {
                by_address.entry(table.address).or_insert(index);
                by_address
            });
    let mut remaining = Vec::new();
    let mut rest = candidates.as_slice();
    let mut io_exhausted = false;
    while let Some((address, tail)) = rest.split_first() {
        let address = *address;
        rest = tail;
        if budget.stopped_now().is_some() {
            remaining.push(address);
            remaining.extend_from_slice(rest);
            break;
        }
        if budget.spend(1).is_err() {
            remaining.push(address);
            remaining.extend_from_slice(rest);
            break;
        }
        let mut raw = vec![0u8; width * 3];
        match mem.read_memory_at(&mut raw, address) {
            Ok(read) if read == raw.len() => {}
            _ => {
                // Unproven bytes are not a failed triple: retry next pass.
                remaining.push(address);
                continue;
            }
        }
        let word_at = |byte_offset: usize| read_word_le(&raw, layout, byte_offset).ok();
        let (Some(name_ptr), Some(table_ptr), Some(flags)) = (
            word_at(interface.name_offset),
            word_at(interface.function_list_offset),
            word_at(interface.flags_offset),
        ) else {
            remaining.push(address);
            continue;
        };
        let Some(table) = by_address.get(&table_ptr).copied() else {
            remaining.push(address);
            continue;
        };
        let (admitted, reasons, triple_refused, triple_io) = admit_interface_triple(
            name_ptr,
            table,
            flags,
            tables,
            maps,
            key,
            mem,
            budget,
            operation_bytes,
            runtime_view,
        );
        for reason in reasons {
            skipped.push(scan_skip(module_path, reason));
        }
        if triple_io {
            skipped.push(scan_skip(
                module_path,
                budget
                    .take_scan_stop_reason()
                    .unwrap_or(IO_CEILING_REASON)
                    .into(),
            ));
            io_exhausted = true;
            remaining.push(address);
            remaining.extend_from_slice(rest);
            break;
        }
        match admitted {
            Some(row) if !interfaces.iter().any(|known| same_interface(known, &row)) => {
                interfaces.push(row);
            }
            Some(_) => {}
            None => {
                debug_assert!(triple_refused, "unadmitted triples always refuse");
                remaining.push(address);
            }
        }
    }
    (remaining, io_exhausted)
}

/// The decode-cursor file key for one opened file under its current
/// pin: `None` when the pass does not resume, an admission is refused,
/// the pin cannot be read or the filesystem cannot name one file (the
/// same cacheability rule as the export facts) — the object then scans
/// fresh this pass and its carried cursor stays as it was, never worse
/// than no cursor. Every syscall is admitted first: the inode
/// classification (`fstatfs`, and on tmpfs the fdinfo and mount-table
/// reads in bounded chunks) and one `fstat` that yields both the pin and
/// the held fd's device. A pin read here that races the facts read
/// simply misses next pass (a changed file is re-read, never trusted
/// stale).
pub(super) fn cursor_file_key_for(
    file: &File,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> Option<InspectedFileKey> {
    if !budget.resume_armed() {
        return None;
    }
    let unique = crate::discovery::identity::file_inodes_are_unique_metered(file, &mut || {
        budget.admit_resume_syscall()
    })?;
    if !unique {
        return None;
    }
    let stat =
        crate::process::metered_io::fstat(std::os::fd::AsRawFd::as_raw_fd(file), &mut || {
            budget.admit_resume_syscall()
        })?
        .ok()?;
    Some(InspectedFileKey::of_stat(&stat, key.device, key.inode))
}

/// One module's decode-cursor write waiting on the bracket: the scan
/// stages its frontier, rows and completeness here and records them
/// only after the mapping and generation validation accepts the
/// module, so a rejected decode never rides the bundle into the next
/// pass (its frontier is not a resume point for unvalidated bytes).
pub(super) struct PendingCursor {
    pub(super) key: Option<DecodeCursorKey>,
    pub(super) module_key: ObjectKey,
    pub(super) fingerprint: Vec<MappingFingerprintEntry>,
    pub(super) tables: SweepFrontier,
    pub(super) ifaces: SweepFrontier,
    pub(super) tables_reprove_below: Option<SweepFrontier>,
    pub(super) anchors: Option<BTreeMap<u64, Vec<usize>>>,
    pub(super) decoded_tables: Vec<ScannedTable>,
    pub(super) decoded_ifaces: Vec<ScannedInterface>,
    pub(super) targets: Vec<MapEntry>,
    pub(super) swept_tables: u64,
    pub(super) swept_ifaces: u64,
    pub(super) data_len: usize,
    pub(super) complete: bool,
    /// Unlinked triple addresses still awaiting their table: carried
    /// hints the link step could not resolve this pass.
    pub(super) unlinked: Vec<u64>,
    /// This pass examined every described RX data range (see
    /// `DecodeCursor::rx_examined`).
    pub(super) rx_examined: bool,
}

/// Whether every mapping the cached decode depended on still
/// resolves to the identical mapping: dependency ranges revalidate on
/// use (the same whole-entry equality the bracket applies), so a
/// table whose external target moved never replays past the move.
pub(super) fn cursor_targets_match(targets: &[MapEntry], maps: &MapIndex<'_>) -> bool {
    targets.iter().all(|target| {
        maps.containing(target.start)
            .is_some_and(|current| current == target)
    })
}

/// Record the staged cursor for one bracket-accepted module, if the
/// module staged one (modules that never swept stage nothing).
pub(super) fn record_pending_cursor(
    budget: &mut CaptureWorkBudget,
    pending: &[PendingCursor],
    module_key: &ObjectKey,
) {
    if let Some(staged) = pending
        .iter()
        .find(|staged| staged.module_key == *module_key)
    {
        record_module_cursor(
            budget,
            staged.key.clone(),
            &staged.fingerprint,
            staged.tables,
            staged.ifaces,
            staged.tables_reprove_below,
            &staged.anchors,
            &staged.decoded_tables,
            &staged.decoded_ifaces,
            &staged.targets,
            staged.swept_tables,
            staged.swept_ifaces,
            staged.data_len,
            staged.complete,
            &staged.unlinked,
            true,
            staged.rx_examined,
        );
    }
}

/// Record the staged cursor for one budget-starved-bracket module whose
/// rows ride for count-only resume but never complete: the unproven
/// generation withholds completion either way, and `validated` records
/// whether the bracket proved the mappings before starving (`Some(true)`
/// verdict) or never ran (`None`: the next use re-proves bytes and
/// re-collects targets instead of replaying).
pub(super) fn record_pending_cursor_uncompleted(
    budget: &mut CaptureWorkBudget,
    pending: &[PendingCursor],
    module_key: &ObjectKey,
    validated: bool,
) {
    if let Some(staged) = pending
        .iter()
        .find(|staged| staged.module_key == *module_key)
    {
        record_module_cursor(
            budget,
            staged.key.clone(),
            &staged.fingerprint,
            staged.tables,
            staged.ifaces,
            staged.tables_reprove_below,
            &staged.anchors,
            &staged.decoded_tables,
            &staged.decoded_ifaces,
            &staged.targets,
            staged.swept_tables,
            staged.swept_ifaces,
            staged.data_len,
            false,
            &staged.unlinked,
            validated,
            staged.rx_examined,
        );
    }
}

/// Record one module's decode cursor after its sweeps (when armed and
/// keyed): progress (or a fully acquired, decoded and validated object)
/// records; a pass that swept nothing new keeps the older cursor.
/// Called both when the scan stops mid-module (the stop is exactly what
/// the next pass resumes from, never complete) and on the normal path
/// (complete only when the finished-scan gate below proved the whole
/// acquisition, decoding and validation).
#[allow(clippy::too_many_arguments)]
pub(super) fn record_module_cursor(
    budget: &mut CaptureWorkBudget,
    cursor_key: Option<DecodeCursorKey>,
    fingerprint: &[MappingFingerprintEntry],
    frontier_tables: SweepFrontier,
    frontier_ifaces: SweepFrontier,
    tables_reprove_below: Option<SweepFrontier>,
    anchors: &Option<BTreeMap<u64, Vec<usize>>>,
    tables: &[ScannedTable],
    interfaces: &[ScannedInterface],
    targets: &[MapEntry],
    swept_tables: u64,
    swept_ifaces: u64,
    data_len: usize,
    complete: bool,
    unlinked: &[u64],
    validated: bool,
    rx_examined: bool,
) {
    let tables_at_end = frontier_tables.snapshot >= data_len;
    let ifaces_at_end = frontier_ifaces.snapshot >= data_len;
    if !budget.resume_armed()
        || cursor_key.is_none()
        || !(swept_tables > 0 || swept_ifaces > 0 || (tables_at_end && ifaces_at_end))
    {
        return;
    }
    let key = cursor_key.expect("cursor key checked");
    // Creation order survives advances: progress must not move a valid
    // cursor to the tail, or oldest-first resume order churns every
    // pass. Only genuinely new cursors take the next sequence.
    let seq = budget
        .decode_cursor(&key)
        .map_or_else(|| budget.decode_cursors_seq_next(), |cursor| cursor.seq);
    budget.record_decode_cursor(
        key,
        DecodeCursor {
            fingerprint: fingerprint.to_vec(),
            tables: frontier_tables,
            interfaces: frontier_ifaces,
            tables_reprove_below,
            anchors: anchors.clone(),
            cached_tables: tables.to_vec(),
            cached_interfaces: interfaces.to_vec(),
            // Completed tables never match a carried hint, so a
            // completed object drops its unlinked list.
            unlinked: if complete {
                Vec::new()
            } else {
                unlinked.to_vec()
            },
            targets: targets.to_vec(),
            complete,
            validated: validated || complete,
            rx_examined,
            seq,
        },
    );
}

/// Read (or reuse the cached) ELF export facts for one opened file
/// under its pin bracket. `key` is the group's maps identity. A repeat
/// scan of the unchanged file reuses the cached facts — or the cached
/// gate refusal (table-cap or pre-parse format) — with zero reads. On
/// filesystems without unique inode numbers the key cannot name one
/// file, so neither is ever cached there: always read, never store.
pub(super) fn provider_facts_for(
    file: &File,
    key: ObjectKey,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<ElfExportFacts, String> {
    let before = pin_of(file)?;
    // Neither policy gates this demand-paged export check on whole size;
    // both charge the header tables before the parse and the remainder
    // after.
    let cache_key = InspectedFileKey::for_open_file(file, key.device, key.inode, before)?;
    // On filesystems without unique inode numbers the key cannot name
    // one file, so the facts are never cached there: always read, never
    // store.
    let cacheable = file_inodes_are_unique(file);
    // Nothing is read for this hit, but the file may have changed since
    // `before`; only the still-unchanged file may reuse the cached facts.
    let cached = if cacheable {
        budget
            .elf_export_facts_for(&cache_key)
            .filter(|_| pin_of(file).is_ok_and(|after| after == before))
    } else {
        None
    };
    // A cached gate refusal reuses the same pin discipline: only
    // the still-unchanged file may skip its header re-probe.
    if cacheable
        && let Some(reason) = budget
            .table_cap_refusal_for(&cache_key)
            .filter(|_| pin_of(file).is_ok_and(|after| after == before))
    {
        return Err(reason);
    }
    match cached {
        Some(facts) => Ok(facts),
        None => {
            let facts = match read_raw_scan_facts_budgeted(file, wanted, budget) {
                Ok(facts) => facts,
                Err(reason) => {
                    // Cache the gate refusal (table-cap or pre-parse
                    // format) under the stable pin bracket, like the
                    // facts below; every other refusal (ceilings,
                    // deadlines, corrupt bytes) re-reads.
                    if cacheable
                        && p11scope_manifest::elf::is_gate_refusal_reason(&reason)
                        && check_pin_after_read(pin_of(file), &before).is_ok()
                    {
                        budget.note_table_cap_refusal(cache_key, reason.clone());
                    }
                    return Err(reason);
                }
            };
            // File-derived anchor exclusions share the export pin bracket.
            check_pin_after_read(pin_of(file), &before)?;
            if cacheable {
                budget.note_elf_export_facts(cache_key, facts.clone());
            }
            Ok(facts)
        }
    }
}
