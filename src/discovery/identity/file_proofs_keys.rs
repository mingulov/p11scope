//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

/// The identity of the file the kernel installed in one mapping (the VMA's
/// `vm_file`), read by following `/proc/<pid>/map_files/<start>-<end>`:
/// `(st_dev, st_ino)` of exactly that file.
///
/// Which identity each side of a C1b comparison uses, and why — this is
/// the fourth time this project has had to get it right:
///
/// - A maps key `(device, inode)` is NOT one file. Maps renders
///   `i_sb->s_dev`: on btrfs one device for every subvolume, while inode
///   numbers repeat across subvolumes (observed here: two unrelated files
///   both rendered `00:23 45598`).
/// - `fstat` of an opened fd is NOT comparable with maps either (1786658:
///   btrfs `st_dev` is the subvolume's anonymous device, 0:37, never the
///   maps device). And since 4.19 (stacked file operations) overlayfs
///   `mmap` installs the BACKING file in the VMA (in v6.6 `ovl_mmap`
///   calls `vma_set_file(vma, realfile)` directly; the
///   `backing_file_mmap` step appears only in v6.8 `fs/backing-file.c`);
///   what changed around 6.8 is only what procfs renders for maps
///   lines. Before, maps shows the backing file itself (observed on
///   6.1 and 6.6, 5498046); from then on it renders the user-visible
///   overlay file (`file_user_inode` in `show_map_vma`; read in the
///   6.17 source). `map_files` stat is the overlay identity on BOTH
///   sides of 6.8, never the backing file: probed on 6.6.157 and
///   7.0.14 (upper-only, lower-layer and second-mount files,
///   xino=off), the `map_files` stat always equals `fstat` of the
///   same path — when the layers are on different filesystems, with
///   xino=off both even share the layer's pseudo `st_dev` (upper
///   `(49, *)`, lower `(50, *)` while the mount itself is `0:48` on
///   6.6), never the backing device maps shows pre-6.8.
/// - So both sides compare like-for-like by construction: the candidate
///   side stats the target's `map_files` range; the pinned side mmaps
///   the held fd itself (one private read-only page, like
///   `KernelSelfMappingProbe`) and stats `/proc/self/map_files` for
///   that mapping. That the `map_files` stat equals `fstat` of the
///   same path is observed (probed on both sides of 6.8) but not
///   relied on. The same kernel path installs both VMAs and the same
///   procfs code renders both
///   (overlay or not, before or after 6.8), so equal identities are the
///   same kernel file: on btrfs the subvolume's `(anon dev, ino)`, unique;
///   on overlay both render this mount's view of the file, which is also
///   why a second mount of the same lower file compares unequal (probed
///   `(66, 11)` vs `(68, 11)` on 6.6).
/// - Following a `map_files` link needs `CAP_SYS_ADMIN` or
///   `CAP_CHECKPOINT_RESTORE` in the initial user namespace (`EPERM`
///   otherwise), for `/proc/self` too. Without it nothing is proven and
///   C1b fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
}

impl FileIdentity {
    pub(crate) fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }
}

/// A provider-candidate object a complete deep scan opened, identified,
/// and found to export no wanted symbol: examined, not a provider. Carries
/// the held fd's `vm_file` identity (see [`FileIdentity`]); an object
/// whose identity could not be read is not recorded as examined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ExaminedObject {
    pub key: ObjectKey,
    pub identity: FileIdentity,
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

/// Filesystems on which a maps key is one file: one superblock renders one
/// device in maps and `stat` alike, and no two simultaneously live inodes
/// of the superblock share an inode number. A positive allowlist; the
/// question for each entry is "can two live inodes in one superblock
/// share a number?":
///
/// - ext2/3/4: the number is the inode's slot in the on-disk inode table.
///   A slot is freed only when the last reference to the inode (a mapping
///   holds one) is dropped, so a mapped file's number is not reused.
/// - XFS: the number encodes the inode's on-disk location (AG, block,
///   offset), also with `inode32`; freed only as for ext4.
/// - squashfs: read-only; numbers are fixed in the image by mksquashfs.
/// - EROFS: read-only; the number is the on-disk nid (on 64-bit `ino_t`
///   it is not folded; this project is x86-64-first).
///
/// Absent, so always proving per range: tmpfs (without `inode64`, the
/// default, numbers come from a wrapping 32-bit counter — global
/// `get_next_ino` before 5.9, per superblock after — so after ~4G
/// allocations a new file can take a live file's number), btrfs (one maps
/// device for every subvolume), overlayfs as rendered from 6.8 on,
/// bcachefs, FUSE and network filesystems.
///
/// The device half: a matched key is checked against an object whose fd
/// this pass holds, and the held fd keeps its superblock alive, so its
/// device (a block device, or an anonymous one) cannot be released and
/// reused by another superblock meanwhile; at any instant one live
/// superblock owns a device. An examined object is not held after its
/// scan, so an unmount and device reuse (e.g. a loop device re-attached
/// to another image) could make its key name another file: that is the
/// accepted unpinned-examined-identity race, which can only change the
/// `complete` bit, never an edge.
pub(crate) const KEY_IS_IDENTITY_FILESYSTEMS: &[(u64, &str)] = &[
    (0xef53, "ext2/ext3/ext4"),
    (0x5846_5342, "xfs"),
    (0x7371_7368, "squashfs"),
    (0xe0f5_e1e2, "erofs"),
];

/// A held fd's self-mapped `vm_file`: its identity and the filesystem
/// magic of the same `map_files` entry (`statfs`, `None` if unreadable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedFile {
    pub identity: FileIdentity,
    pub fs_magic: Option<u64>,
}

impl MappedFile {
    /// These filesystems preserve the mapping behind a held, unchanged file.
    /// Btrfs is included here because fstat-to-fstat includes the subvolume
    /// device; it still requires every target range's map_files proof below.
    /// Overlay backing switches, wrapping (`inode32`) tmpfs inode numbers
    /// and unknown filesystems keep the ordinary fresh self-mapping probe
    /// ([`Self::retainable_for`] still retains unique-inode tmpfs).
    pub(crate) fn may_retain(&self) -> bool {
        self.fs_magic.is_some_and(|magic| {
            magic == 0x9123_683e
                || KEY_IS_IDENTITY_FILESYSTEMS
                    .iter()
                    .any(|(allowed, _)| *allowed == magic)
        })
    }

    /// Whether this proof may be reused for a held, pin-unchanged file
    /// without a fresh self-mapping: the [`Self::may_retain`]
    /// filesystems, plus tmpfs mounts with proven-unique inodes. Tmpfs
    /// with `inode64` (the modern default) names one file per number
    /// exactly like the allowlisted filesystems; with `inode32` the
    /// 32-bit counter wraps and two live files can share a number, so
    /// retention stays off there. Both the stored proof and the live fd
    /// must agree on tmpfs, and the mount's uniqueness is re-verified
    /// per call (reads only: fstatfs plus the bounded mount-table
    /// lookup, no mapping and no epoch churn); any classification
    /// failure fails closed to a fresh probe. The pin recheck at the
    /// call site still guards content changes. Without this every sweep
    /// pass re-maps every tmpfs object in the multi-threaded observer,
    /// and each of those mappings globalizes the file's instance epoch,
    /// shedding calls stamped before the re-verified observation.
    pub(crate) fn retainable_for(&self, file: &std::fs::File) -> bool {
        use std::os::fd::AsRawFd as _;
        if self.may_retain() {
            return true;
        }
        if self.fs_magic != Some(super::file_proofs_identity::TMPFS_SUPER_MAGIC) {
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
        current == super::file_proofs_identity::TMPFS_SUPER_MAGIC
            && super::file_proofs_identity::filesystem_without_unique_inodes(file.as_raw_fd())
                .is_ok_and(|kind| kind.is_none())
    }

    /// Whether userspace identity cannot prove this file: it sits on
    /// overlayfs, where a stale lower mapping keeps the fresh upper
    /// `(dev, ino)` across a copy-up, or its filesystem is unproven
    /// (`statfs` unreadable — fail closed). Such keys need the kernel
    /// proof; the sweep never falls back to userspace identity for them.
    pub(crate) fn is_overlay_or_unproven(&self) -> bool {
        self.fs_magic
            .is_none_or(|magic| magic == scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC)
    }

    /// Whether the maps key `key` is this file's identity, so a range
    /// rendered under it in any process is this file: the identity equals
    /// `(makedev(key.device), key.inode)` AND the filesystem is on
    /// [`KEY_IS_IDENTITY_FILESYSTEMS`]. Either failing keeps the per-range
    /// `map_files` proof.
    pub(crate) fn key_is_identity(&self, key: ObjectKey) -> bool {
        let (Ok(major), Ok(minor)) = (
            u32::try_from(key.device.major),
            u32::try_from(key.device.minor),
        ) else {
            return false;
        };
        let device = libc::makedev(major, minor);
        self.identity
            == (FileIdentity {
                dev: device,
                ino: key.inode,
            })
            && self.fs_magic.is_some_and(|magic| {
                KEY_IS_IDENTITY_FILESYSTEMS
                    .iter()
                    .any(|(allowed, _)| *allowed == magic)
            })
    }
}

/// The `vm_file` identity of `[start, end)` in `pid` (see
/// [`FileIdentity`]). Metadata only: nothing is opened or read.
pub(crate) fn map_files_identity(pid: u32, start: u64, end: u64) -> std::io::Result<FileIdentity> {
    map_files_entry_identity(&format!("/proc/{pid}/map_files/{start:x}-{end:x}"))
}

/// One process's `/proc/<pid>/map_files` directory, held open so each
/// range is one `fstatat` relative to it instead of a full `/proc` path
/// walk (DR-C1b-3). The same entry, followed the same way, as
/// [`map_files_identity`]: like for like. The directory names the process
/// it was opened for; after an exit its lookups fail and never reach a
/// process that reuses the pid.
pub(crate) struct MapFilesDir {
    pub(super) dir: std::fs::File,
}

impl MapFilesDir {
    pub(crate) fn open(pid: u32) -> std::io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(format!("/proc/{pid}/map_files"))
            .map(|dir| Self { dir })
    }

    /// The held directory's own metadata: which process's directory it is.
    #[cfg(test)]
    pub(crate) fn directory_metadata(&self) -> std::io::Result<std::fs::Metadata> {
        self.dir.metadata()
    }

    /// The `vm_file` identity of `[start, end)`: [`map_files_identity`]
    /// relative to the held directory (the entry is followed, as `stat`
    /// follows it).
    pub(crate) fn identity(&self, start: u64, end: u64) -> std::io::Result<FileIdentity> {
        let mut name = [0u8; MAP_FILES_NAME_LEN];
        write_map_files_name(start, end, &mut name);
        let mut buf = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: a valid directory fd, a writable stat buffer read only on
        // success, and `name`, which holds `{hex}-{hex}` plus its NUL
        // terminator with no interior NUL, so its pointer is a valid
        // NUL-terminated relative name for the call.
        if unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                name.as_ptr() as *const libc::c_char,
                buf.as_mut_ptr(),
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: initialized by the successful `fstatat`.
        let stat = unsafe { buf.assume_init() };
        Ok(FileIdentity {
            dev: stat.st_dev,
            ino: stat.st_ino,
        })
    }
}

/// `{start:x}-{end:x}` plus the NUL terminator: 16 hex digits per bound.
pub(super) const MAP_FILES_NAME_LEN: usize = 16 + 1 + 16 + 1;

/// Render `{start:x}-{end:x}` into `out` — exactly what `format!` would
/// produce, without the per-range allocation — and NUL-terminate it.
/// Returns the name length without the terminator.
pub(super) fn write_map_files_name(
    start: u64,
    end: u64,
    out: &mut [u8; MAP_FILES_NAME_LEN],
) -> usize {
    fn write_hex(value: u64, out: &mut [u8], mut index: usize) -> usize {
        let digits = if value == 0 {
            1
        } else {
            u32::div_ceil(u64::BITS - value.leading_zeros(), 4) as usize
        };
        for shift in (0..digits).rev() {
            let digit = ((value >> (4 * shift)) & 0xf) as u8;
            out[index] = if digit < 10 {
                b'0' + digit
            } else {
                b'a' + digit - 10
            };
            index += 1;
        }
        index
    }

    let mut len = write_hex(start, out, 0);
    out[len] = b'-';
    len = write_hex(end, out, len + 1);
    out[len] = 0;
    len
}

pub(super) fn map_files_entry_identity(entry: &str) -> std::io::Result<FileIdentity> {
    let metadata = std::fs::metadata(entry)?;
    Ok(FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

/// [`map_files_entry_identity`] plus the filesystem magic of the same
/// entry, read with `statfs` (which follows the link like `stat`).
pub(super) fn map_files_entry_file(entry: &str) -> std::io::Result<MappedFile> {
    let identity = map_files_entry_identity(entry)?;
    let fs_magic = std::ffi::CString::new(entry).ok().and_then(|path| {
        let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `statfs` fills `buf` for a valid C path; read only on success.
        (unsafe { libc::statfs(path.as_ptr(), buf.as_mut_ptr()) } == 0).then(|| {
            // SAFETY: initialized by the successful `statfs`. `f_type` is
            // signed on some ABIs; the magic numbers are 32-bit values.
            #[allow(clippy::unnecessary_cast)]
            let magic = (unsafe { buf.assume_init().f_type }) as u64 & 0xffff_ffff;
            magic
        })
    });
    Ok(MappedFile { identity, fs_magic })
}

/// The `vm_file` identity of a held fd: mmap one page (`PROT_READ`,
/// `MAP_PRIVATE`, never `PROT_EXEC`, unmapped on every path) and stat this
/// process's own `map_files` entry for it. Like-for-like with
/// [`map_files_identity`] of a target that maps the same file. Includes the
/// filesystem magic of that same entry, read while the self-mapping exists.
pub(crate) fn self_mapped_file(file: &std::fs::File) -> Result<MappedFile, String> {
    if file.metadata().map_err(|e| e.to_string())?.len() == 0 {
        return Err("an empty file cannot be mapped".into());
    }
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let len = usize::try_from(page).unwrap_or(4096).max(1);
    // SAFETY: one private read-only page of a borrowed valid fd at offset
    // 0; never PROT_EXEC; unmapped by the guard below.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return Err(format!(
            "mapping the held object failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _mapping = SelfMapping { base, len };
    let start = base as u64;
    let end = start + len as u64;
    match map_files_entry_file(&format!("/proc/self/map_files/{start:x}-{end:x}")) {
        Ok(mapped) => Ok(mapped),
        // The kernel merged the page into a neighbouring VMA: find the
        // VMA that contains it and stat that entry instead.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let maps = std::fs::read_to_string("/proc/self/maps").map_err(|e| e.to_string())?;
            let range = maps
                .lines()
                .filter_map(|line| line.split_ascii_whitespace().next())
                .find(|range| {
                    range.split_once('-').is_some_and(|(low, high)| {
                        u64::from_str_radix(low, 16).is_ok_and(|low| low <= start)
                            && u64::from_str_radix(high, 16).is_ok_and(|high| end <= high)
                    })
                })
                .ok_or("the held object's self-mapping was not found")?;
            map_files_entry_file(&format!("/proc/self/map_files/{range}"))
                .map_err(|e| format!("map_files of the held object: {e}"))
        }
        Err(error) => {
            // Without CAP_CHECKPOINT_RESTORE (or CAP_SYS_ADMIN) the
            // self-mapping proof is unavailable: name the capability
            // once, then fail exactly as before.
            if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) {
                crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS);
            }
            Err(format!("map_files of the held object: {error}"))
        }
    }
}

/// The pin reopens the scanned object by path, and on btrfs a path swapped
/// between the scan and the pin to another subvolume's file with the same
/// inode number keeps the maps key. When both `vm_file` identities were
/// readable they must be equal; an unreadable pin side keeps the key check
/// as the proof, exactly as before.
pub(super) fn check_same_scanned_file(
    scanned: FileIdentity,
    pinned: Result<FileIdentity, String>,
) -> Result<(), String> {
    match pinned {
        Ok(pinned) if pinned != scanned => Err(format!(
            "identity_mismatch: the pinned file (st_dev {} st_ino {}) is not the file the scan \
             read (st_dev {} st_ino {})",
            pinned.dev, pinned.ino, scanned.dev, scanned.ino
        )),
        _ => Ok(()),
    }
}

/// One private read-only page of a held fd, unmapped on drop.
pub(super) struct SelfMapping {
    pub(super) base: *mut libc::c_void,
    pub(super) len: usize,
}

impl Drop for SelfMapping {
    fn drop(&mut self) {
        // SAFETY: exactly this range was mapped with mmap, is owned here
        // exclusively, and Drop runs once.
        unsafe {
            libc::munmap(self.base, self.len);
        }
    }
}

impl Entry {
    pub(super) fn reusable_mapped_file(&self) -> Option<MappedFile> {
        self.mapped.filter(|mapped| {
            !self.overlay
                && !self.collapsed
                && mapped.retainable_for(&self.file)
                && pin_of(&self.file).is_ok_and(|current| current == self.pin)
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

/// Whether a pin path-open failure retries through the VMA's own
/// `map_files` link: an unreachable root (`ESRCH` under a live
/// generation pin — a sandboxed process jailed in a dead helper's
/// `/proc/<pid>/fdinfo`, not an exit), or a file the retained root
/// cannot see (`ENOENT` under a foreign root — a chrooted daemon whose
/// foreign mount namespace correctly refuses the host fallback, not an
/// exit either). `ENOENT` under the observer's own root is a genuinely
/// missing file and never retries, and neither does any other errno.
pub(super) fn pin_map_files_fallback_triggered(failure: &MappedOpenError) -> bool {
    failure.errno == Some(libc::ESRCH)
        || (failure.errno == Some(libc::ENOENT) && failure.foreign_target_root.is_some())
}

/// How the pin-side `map_files` open-and-prove failed, before the caller
/// maps it to its own gap vocabulary: an attempt that never produced
/// a provable file (the open, the metadata, or either identity
/// unreadable) keeps the caller's own failure record, while a served
/// file refused on its own evidence (non-regular, over the shared
/// size cap, or a proven stranger) refuses with its own reason. The
/// `Unproven` detail is the `(map_files fallback: …)` text. `Wait`
/// (fix6 A3) is handle exhaustion at the fallback open itself: the pin
/// waits for the next tick instead of failing.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum PinMapFilesRefusal {
    Unproven(String),
    Refused(String),
    Wait(String),
}

/// Whether a pathname carries the kernel's replaced-file marker: the
/// scanner publishes a still-mapped replaced copy's rendering
/// verbatim in `ScannedModule.path`, so a scan-produced raw path can
/// end in ` (deleted)` exactly like its maps entry. Mirrors the
/// scan's own classification: such a path names an unlinked file,
/// never a live pathname to open.
pub(super) fn path_is_deleted_marker(path: &str) -> bool {
    path.ends_with(" (deleted)")
}

/// Whether a fresh maps entry renders its file as replaced.
pub(super) fn entry_is_deleted_marker(entry: &MapEntry) -> bool {
    entry
        .raw_path
        .as_deref()
        .is_some_and(|path| path.ends_with(b" (deleted)".as_slice()))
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
                && !entry_is_deleted_marker(entry)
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
    proof: &[(&MapEntry, std::io::Result<FileIdentity>)],
    opened: usize,
    raw: &RawObjectInstance,
) -> Result<(), PinMapFilesRefusal> {
    use crate::discovery::scan::RangeProofVerdict;
    use PinMapFilesRefusal::{Refused, Unproven};
    // A replaced file never proves here, however equal its still-
    // mapped copy reads: a deleted marker on the scanned path or on
    // any same-key proof range (kept in the set above) refuses with
    // the scan's named replaced-file gap.
    if path_is_deleted_marker(&raw.path)
        || proof
            .iter()
            .any(|(entry, _)| entry_is_deleted_marker(entry))
    {
        return Err(Refused(
            crate::discovery::scan::REPLACED_PROVIDER_REASON.into(),
        ));
    }
    let Some((first, ranged)) = proof.get(opened) else {
        return Err(Unproven("the group has no VMA range to open".into()));
    };
    let ranged = match ranged {
        Ok(ranged) => ranged,
        Err(error) => {
            return Err(Unproven(format!("VMA identity unreadable: {error}")));
        }
    };
    if held_file.identity != *ranged {
        return Err(Refused(format!(
            "map_files range {:x}-{:x} is another file (st_dev {} st_ino {}) than the \
             opened VMA file (st_dev {} st_ino {}): maps key {}:{} inode {} was refused \
             without a proven file",
            first.start,
            first.end,
            ranged.dev,
            ranged.ino,
            held_file.identity.dev,
            held_file.identity.ino,
            raw.key.device.major,
            raw.key.device.minor,
            raw.key.inode
        )));
    }
    for (entry, mapped) in proof {
        match crate::discovery::scan::range_proof_verdict(held_file, entry, mapped) {
            RangeProofVerdict::Proven | RangeProofVerdict::Skipped => {}
            RangeProofVerdict::NeedsWitness => {
                return Err(Unproven(format!(
                    "map_files range {:x}-{:x} needs the original-file witness; the pin cannot spend it",
                    entry.start, entry.end
                )));
            }
            RangeProofVerdict::Stranger(identity) => {
                return Err(Refused(format!(
                    "mapped range {:x}-{:x} is another file (st_dev {} st_ino {}) than the opened \
                     object (st_dev {} st_ino {}): maps key {}:{} inode {} names more than one file",
                    entry.start,
                    entry.end,
                    identity.dev,
                    identity.ino,
                    held_file.identity.dev,
                    held_file.identity.ino,
                    raw.key.device.major,
                    raw.key.device.minor,
                    raw.key.inode
                )));
            }
        }
    }
    Ok(())
}

/// One assembled pin proof: every same-key range in maps order with
/// its fresh `map_files` identity read.
pub(super) type PinProof<'a> = Vec<(&'a MapEntry, std::io::Result<FileIdentity>)>;

/// Splice the opened range's already-read identity into its maps-order
/// position among the sibling proofs: the fallback reads the opened
/// VMA range first (it must open before proving), then every other
/// same-key range, and the proof must run in maps order with the
/// opened index known. Verifies the threading instead of trusting it:
/// `opened` must address `first` in `group`, and `siblings` must be
/// exactly the group's other ranges in order (pointer identity on
/// both sides). `None` fails the caller closed to `Unproven` — a
/// racing VMA that left its group, never a misordered proof.
pub(super) fn pin_proof_assembly<'a>(
    group: &[&'a MapEntry],
    opened: usize,
    first: &'a MapEntry,
    ranged: std::io::Result<FileIdentity>,
    siblings: PinProof<'a>,
) -> Option<(PinProof<'a>, usize)> {
    if !group
        .get(opened)
        .is_some_and(|entry| std::ptr::eq(*entry, first))
    {
        return None;
    }
    if siblings.len() != group.len().saturating_sub(1) {
        return None;
    }
    let mut rest = siblings.iter();
    for (index, entry) in group.iter().enumerate() {
        if index == opened {
            continue;
        }
        match rest.next() {
            Some((sibling, _)) if std::ptr::eq(*sibling, *entry) => {}
            _ => return None,
        }
    }
    let mut proof = siblings;
    proof.insert(opened, (first, ranged));
    Some((proof, opened))
}

/// Open the pinned object's VMA file through `/proc/<pid>/map_files`
/// when the target root cannot serve it (see
/// [`pin_map_files_fallback_triggered`]): the pin twin of the scan-side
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
) -> Result<(std::fs::File, MappingFileKey), PinMapFilesRefusal> {
    use PinMapFilesRefusal::{Refused, Unproven};
    // A scan-produced deleted path names a replaced file: refuse it
    // with the named gap before any maps read, so the fallback can
    // never open the still-mapped old copy the ordinary pin refuses.
    if path_is_deleted_marker(&raw.path) {
        return Err(Refused(
            crate::discovery::scan::REPLACED_PROVIDER_REASON.into(),
        ));
    }
    let maps = view
        .with_filesystem(budget, |filesystem, _| {
            filesystem.open_maps().map_err(|error| error.to_string())
        })
        .map_err(Unproven)?;
    let entries = read_maps_or_refuse(maps, budget, crate::attach::monotonic_ns)
        .map_err(|error| Unproven(error.to_string()))?;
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
                PinMapFilesRefusal::Wait(error.to_string())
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
        if !unresolved_fd_matches_maps(&file, fd_key, raw.key, budget) {
            return Err(Refused(format!(
                "opened object identity {}:{} inode {} does not match mapped object {}:{} inode {}",
                fd_key.device.major,
                fd_key.device.minor,
                fd_key.inode,
                raw.key.device.major,
                raw.key.device.minor,
                raw.key.inode
            )));
        }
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
