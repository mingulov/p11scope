//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The `map_files` bridge: `vm_file` identities on both sides.
//!
//! Ports `MapFilesDir`, `map_files_identity`,
//! `map_files_entry_identity`, `map_files_entry_file`,
//! `write_map_files_name`, `self_mapped_file`, `self_mapped_identity`
//! and the `SelfMapping` guard
//! (`src/discovery/identity/file_proofs_keys.rs`, the test-only
//! `self_mapped_identity` in `src/discovery/identity.rs`), the two
//! fallback triggers (`map_files_fallback_triggered` in
//! `src/discovery/scan/witness.rs`, `pin_map_files_fallback_triggered`
//! in `src/discovery/identity/file_proofs_keys.rs`: identical bodies),
//! and the two refusal
//! enums (`MapFilesRefusal`, `PinMapFilesRefusal`) as one
//! [`MapFilesRefusal`]: every comparison is like-for-like kernel
//! identities, never `fstat` against maps. Following a `map_files`
//! link needs `CAP_SYS_ADMIN` or `CAP_CHECKPOINT_RESTORE`; without it
//! nothing is proven.
//!
//! The capability note (`caps::note_lacking`) the in-tree code emits on
//! `EACCES`/`EPERM` cannot run here (app disclosure surface), so the
//! proving functions take a `note_caps` callback the caller supplies
//! (at the switch: `|| crate::caps::note_lacking(&MAP_FILES_BITS)`).
//! The open-and-prove drivers (`map_files_open_proven`,
//! `pin_map_files_fallback` and their fallbacks) stay app-side until
//! the switch: they orchestrate views, mount caches and budgets, while
//! this module owns every proof they run.

use crate::file::keys::StatFileId;
use crate::file::mapped::MappedFile;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;

/// How the pin-side `map_files` open-and-prove failed, before the caller
/// maps it to its own gap vocabulary: an attempt that never produced
/// a provable file (the open, the metadata, or either identity
/// unreadable) keeps the caller's own failure record, while a served
/// file refused on its own evidence (non-regular, over the shared
/// size cap, or a proven stranger) refuses with its own reason. The
/// `Unproven` detail is the `(map_files fallback: …)` text. `Wait` is
/// handle exhaustion at the fallback open itself: the pin waits for
/// the next tick instead of failing.
///
/// Unifies the scan-side `MapFilesRefusal` (two variants) and the
/// pin-side `PinMapFilesRefusal` (three): the only difference between
/// the two copies is `Wait`, which only the pin-side open constructs
/// (the scan-side open maps every failure to `Unproven`).
#[derive(Debug, PartialEq, Eq)]
pub enum MapFilesRefusal {
    /// No provable file resulted; keep the caller's failure record.
    Unproven(String),
    /// A served file refused on its own evidence; this reason wins.
    Refused(String),
    /// Handle exhaustion at the open; wait for the next tick.
    Wait(String),
}

/// Whether a path-open failure retries through the VMA's own
/// `map_files` link: an unreachable root (`ESRCH` under a live
/// generation pin — a sandboxed process jailed in a dead helper's
/// `/proc/<pid>/fdinfo`, not an exit), or a file the retained root
/// cannot see (`ENOENT` under a foreign root — a chrooted daemon whose
/// foreign mount namespace correctly refuses the host fallback, not an
/// exit either). `ENOENT` under the observer's own root is a genuinely
/// missing file and never retries, and neither does any other errno.
///
/// Ports both trigger copies (scan-side and pin-side are token
/// identical) over the extracted `(errno, foreign)` pair: `foreign`
/// is whether the failure carried a foreign target root.
pub fn map_files_fallback_triggered(errno: Option<i32>, foreign_target_root: bool) -> bool {
    errno == Some(libc::ESRCH) || (errno == Some(libc::ENOENT) && foreign_target_root)
}

/// The `vm_file` identity of `[start, end)` in `pid` (see
/// [`StatFileId`]). Metadata only: nothing is opened or read.
pub fn map_files_identity(pid: u32, start: u64, end: u64) -> std::io::Result<StatFileId> {
    map_files_entry_identity(&format!("/proc/{pid}/map_files/{start:x}-{end:x}"))
}

/// One process's `/proc/<pid>/map_files` directory, held open so each
/// range is one `fstatat` relative to it instead of a full `/proc` path
/// walk (DR-C1b-3). The same entry, followed the same way, as
/// [`map_files_identity`]: like for like. The directory names the process
/// it was opened for; after an exit its lookups fail and never reach a
/// process that reuses the pid.
pub struct MapFilesDir {
    dir: std::fs::File,
}

impl MapFilesDir {
    /// Hold `/proc/<pid>/map_files` open as a directory.
    pub fn open(pid: u32) -> std::io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(format!("/proc/{pid}/map_files"))
            .map(|dir| Self { dir })
    }

    /// The held directory's own metadata: which process's directory it is.
    ///
    /// Unconditional here (the in-tree copy is `#[cfg(test)]`-only):
    /// the switch needs it for the tests that prove the held directory.
    pub fn directory_metadata(&self) -> std::io::Result<std::fs::Metadata> {
        self.dir.metadata()
    }

    /// The `vm_file` identity of `[start, end)`: [`map_files_identity`]
    /// relative to the held directory (the entry is followed, as `stat`
    /// follows it).
    pub fn identity(&self, start: u64, end: u64) -> std::io::Result<StatFileId> {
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
        Ok(StatFileId::from_stat(&stat))
    }
}

/// `{start:x}-{end:x}` plus the NUL terminator: 16 hex digits per bound.
pub const MAP_FILES_NAME_LEN: usize = 16 + 1 + 16 + 1;

/// Render `{start:x}-{end:x}` into `out` — exactly what `format!` would
/// produce, without the per-range allocation — and NUL-terminate it.
/// Returns the name length without the terminator.
pub fn write_map_files_name(start: u64, end: u64, out: &mut [u8; MAP_FILES_NAME_LEN]) -> usize {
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

/// The `vm_file` identity of one `map_files` entry path.
///
/// Visibility lift (the in-tree copy is private): the switch's
/// differential tests call it directly; the logic is unchanged.
pub fn map_files_entry_identity(entry: &str) -> std::io::Result<StatFileId> {
    let metadata = std::fs::metadata(entry)?;
    Ok(StatFileId::from_metadata(&metadata))
}

/// [`map_files_entry_identity`] plus the filesystem magic of the same
/// entry, read with `statfs` (which follows the link like `stat`).
///
/// Visibility lift, like [`map_files_entry_identity`].
pub fn map_files_entry_file(entry: &str) -> std::io::Result<MappedFile> {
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

/// The `vm_file` identity of a held fd, through [`self_mapped_file`].
///
/// Unconditional here (the in-tree copy is `#[cfg(test)]`-only), with
/// the capability callback threaded through like its parent.
pub fn self_mapped_identity(
    file: &std::fs::File,
    note_caps: &mut dyn FnMut(),
) -> Result<StatFileId, String> {
    self_mapped_file(file, note_caps).map(|mapped| mapped.identity)
}

/// The `vm_file` identity of a held fd: mmap one page (`PROT_READ`,
/// `MAP_PRIVATE`, never `PROT_EXEC`, unmapped on every path) and stat this
/// process's own `map_files` entry for it. Like-for-like with
/// [`map_files_identity`] of a target that maps the same file. Includes the
/// filesystem magic of that same entry, read while the self-mapping exists.
///
/// `note_caps` runs exactly where the in-tree code notes the missing
/// `map_files` capability (on `EACCES`/`EPERM` from the entry stat).
pub fn self_mapped_file(
    file: &std::fs::File,
    note_caps: &mut dyn FnMut(),
) -> Result<MappedFile, String> {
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
    let _mapping = ProbeMapping { base, len };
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
                note_caps();
            }
            Err(format!("map_files of the held object: {error}"))
        }
    }
}

/// The served file's own key, re-stated for the exempt-path maps-key
/// check (the exemption skips the mount-table guard, so the proven file
/// is bound to the maps key here instead — a fresh read, never a reused
/// identity). Ports the `ScanIo::restated_fd_key` default: the only
/// other definition is a scripted-test override, so whole-item
/// mirroring cannot pin it (see the differential test).
pub fn restated_fd_key(file: &std::fs::File) -> std::io::Result<crate::file::keys::MapsFileKey> {
    file.metadata().map(|metadata| {
        crate::file::keys::MapsFileKey::from_stat(
            crate::dev::StatDev::from_word(metadata.dev()),
            metadata.ino(),
        )
    })
}

/// One private read-only page of a held fd, unmapped on drop.
///
/// Merges the three in-tree guards (`SelfMapping` in
/// `src/discovery/identity/file_proofs_keys.rs`, `MappedProbe` in
/// `crates/manifest/src/identity/mapping.rs`, and the test-only
/// `PaddedProbeMapping` in `src/discovery/identity.rs`): all three map
/// one `PROT_READ`/`MAP_PRIVATE`
/// page and `munmap` exactly it on drop. Internal to the two probes
/// ([`self_mapped_file`] here,
/// [`kernel_maps_key_for`](crate::file::probe::kernel_maps_key_for));
/// pinned by the no-lingering-mapping tests, not by a mirror row (three
/// `Drop` impls defeat whole-item resolution).
pub(crate) struct ProbeMapping {
    /// The mapped base (set by the probing constructor).
    pub(crate) base: *mut libc::c_void,
    /// The mapped length (one page).
    pub(crate) len: usize,
}

impl Drop for ProbeMapping {
    fn drop(&mut self) {
        // SAFETY: exactly this range was mapped with mmap, is owned here
        // exclusively, and Drop runs once.
        unsafe {
            libc::munmap(self.base, self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_rendering_matches_format_on_edges() {
        for (start, end) in [
            (0, 0),
            (0, 1),
            (0x7f00_0000_0000, 0x7f00_0000_1000),
            (u64::MAX, u64::MAX),
        ] {
            let mut out = [0u8; MAP_FILES_NAME_LEN];
            let len = write_map_files_name(start, end, &mut out);
            let want = format!("{start:x}-{end:x}");
            assert_eq!(&out[..len], want.as_bytes());
            assert_eq!(out[len], 0);
        }
    }

    #[test]
    fn triggers_fire_only_for_unreachable_or_foreign_roots() {
        assert!(map_files_fallback_triggered(Some(libc::ESRCH), false));
        assert!(map_files_fallback_triggered(Some(libc::ESRCH), true));
        assert!(map_files_fallback_triggered(Some(libc::ENOENT), true));
        assert!(!map_files_fallback_triggered(Some(libc::ENOENT), false));
        assert!(!map_files_fallback_triggered(Some(libc::EACCES), true));
        assert!(!map_files_fallback_triggered(Some(libc::EPERM), true));
        assert!(!map_files_fallback_triggered(None, true));
        assert!(!map_files_fallback_triggered(None, false));
    }
}
