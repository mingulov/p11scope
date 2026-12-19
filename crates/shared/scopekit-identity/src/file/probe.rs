//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The self-mapping probe: how the kernel renders one held fd in maps.
//!
//! Ports the `SelfMappingProbe` trait, `KernelSelfMappingProbe`,
//! `ProbeBudget`, `UnboundedProbeBudget` (and the two checked
//! `fd_is_on_*_checked` methods of the trait and the kernel probe),
//! `fd_fstatfs_type`,
//! `fd_is_on_overlayfs`, `fd_is_on_btrfs`, `fstatfs_failed`,
//! `has_mappable_bytes`, `kernel_maps_key_for`,
//! `read_self_maps_key_for`, `opened_file_matches_maps`,
//! `self_mapped_fallback_detailed`, `self_mapped_fallback_key` and the
//! probed-line parser (`crates/manifest/src/identity/mapping.rs`), plus
//! `unresolved_fd_matches_maps`
//! (`src/discovery/identity/file_proofs_identity.rs`): the
//! split-identity seams for overlayfs and btrfs. The observer's
//! `CaptureWorkBudget` adapter stays app-side; the crate's budget
//! surface is the domain-free [`ProbeBudget`] trait.
//!
//! One `crate::` note: the in-tree probe lives in the manifest crate
//! behind the `identify` feature; the port drops the feature gate
//! (this crate has no features) and the `MappedProbe` guard merges
//! into the shared
//! [`ProbeMapping`](crate::file::map_files::ProbeMapping) guard.

use crate::file::allowlist::{BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC};
use crate::file::keys::MapsFileKey;
use std::os::fd::AsRawFd as _;

/// The accounting surface the probe's `/proc/self/maps` read charges.
/// The observer adapts `CaptureWorkBudget` 1:1 (deadline, per-chunk
/// and per-line units, bytes); callers without a budget pass
/// [`UnboundedProbeBudget`]. The 1 MiB single-line cap and
/// stop-at-match bound apply in both.
pub trait ProbeBudget {
    /// True when the caller is already stopped (deadline or ceiling).
    fn probe_expired(&mut self) -> bool;
    /// Bytes the read may take this chunk, honouring the caller's ceilings.
    fn probe_allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize;
    /// Spend one work unit; false refuses (exhausted).
    fn probe_spend(&mut self) -> bool;
    /// Record bytes actually read.
    fn probe_record_io(&mut self, bytes: usize);
}

/// [`ProbeBudget`] for callers without a capture budget: never expires,
/// always allows, always spends, records nothing. The probe's own bounds
/// (stop at the mapping's line, 1 MiB single-line cap, fail closed) still
/// apply.
pub struct UnboundedProbeBudget;

impl ProbeBudget for UnboundedProbeBudget {
    fn probe_expired(&mut self) -> bool {
        false
    }

    fn probe_allowed_io(&mut self, _operation_bytes: u64, wanted: usize) -> usize {
        wanted
    }

    fn probe_spend(&mut self) -> bool {
        true
    }

    fn probe_record_io(&mut self, _bytes: usize) {}
}

/// How the kernel renders one held fd in `/proc` maps.
pub trait SelfMappingProbe {
    /// Whether `file` was reached through an overlay mount (`fstatfs` magic).
    fn fd_is_on_overlayfs(&self, file: &std::fs::File) -> bool;
    /// Whether `file` was reached directly on btrfs (`fstatfs` magic, not
    /// through overlay: overlay reports its own magic). Like overlay, the
    /// mount-table device can differ from the maps rendering, so the same
    /// proof applies.
    fn fd_is_on_btrfs(&self, file: &std::fs::File) -> bool;
    /// The checked overlay answer: `Err` when the membership could
    /// not be asked, so callers that must not mistake "could not
    /// ask" for "not overlay" fail closed. Defaults to the plain
    /// answer; the kernel probe asks for real.
    fn fd_is_on_overlayfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        Ok(self.fd_is_on_overlayfs(file))
    }
    /// The checked btrfs answer, like the overlay one.
    fn fd_is_on_btrfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        Ok(self.fd_is_on_btrfs(file))
    }
    /// How the kernel renders `file` in `/proc` maps: one private read-only
    /// page of the fd, then its own maps line. `None` is inconclusive and
    /// always refuses. The read is charged to `budget` and stops at the
    /// mapping's line.
    fn kernel_maps_key(
        &self,
        file: &std::fs::File,
        budget: &mut dyn ProbeBudget,
    ) -> Option<MapsFileKey>;
}

/// [`SelfMappingProbe`] against the live kernel.
pub struct KernelSelfMappingProbe;

impl SelfMappingProbe for KernelSelfMappingProbe {
    fn fd_is_on_overlayfs(&self, file: &std::fs::File) -> bool {
        fd_is_on_overlayfs(file)
    }

    fn fd_is_on_btrfs(&self, file: &std::fs::File) -> bool {
        fd_is_on_btrfs(file)
    }

    fn fd_is_on_overlayfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        fd_fstatfs_type(file).map(|magic| magic == OVERLAYFS_SUPER_MAGIC)
    }

    fn fd_is_on_btrfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        fd_fstatfs_type(file).map(|magic| magic & 0xffff_ffff == BTRFS_SUPER_MAGIC)
    }

    fn kernel_maps_key(
        &self,
        file: &std::fs::File,
        budget: &mut dyn ProbeBudget,
    ) -> Option<MapsFileKey> {
        kernel_maps_key_for(file, budget)
    }
}

/// The `fstatfs` filesystem magic for `file`, or the error: the one
/// checked read behind the overlay/btrfs membership answers. Ports
/// `fd_fstatfs_type` (`crates/manifest/src/identity/mapping.rs`):
/// callers that must tell "not on this filesystem" from "could not
/// ask" use this (or the checked probe methods); the plain boolean
/// answers below collapse errors to `false`.
pub fn fd_fstatfs_type(file: &std::fs::File) -> Result<u64, String> {
    let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fstatfs` fills `buf` for a valid fd and is only read on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), buf.as_mut_ptr()) } != 0 {
        return Err(format!(
            "fstatfs failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the successful `fstatfs` above initialized `buf`.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    Ok(unsafe { buf.assume_init().f_type as u64 })
}

/// `ovl_statfs` reports the underlying filesystem's numbers but overrides
/// `f_type` with the overlay's own magic, so this answers "was this file
/// reached *through* an overlay mount", which is the question, and not "what
/// is it ultimately stored on". Fail-closed: an `fstatfs` error is not
/// overlay.
pub fn fd_is_on_overlayfs(file: &std::fs::File) -> bool {
    fd_fstatfs_type(file).is_ok_and(|magic| magic == OVERLAYFS_SUPER_MAGIC)
}

/// Whether `file` was reached directly on btrfs (`fstatfs` magic). Through
/// overlay the magic reads overlay, never btrfs, so the two answers are
/// exclusive in practice. Fail-closed like the overlay check.
pub fn fd_is_on_btrfs(file: &std::fs::File) -> bool {
    fd_fstatfs_type(file).is_ok_and(|magic| magic & 0xffff_ffff == BTRFS_SUPER_MAGIC)
}

/// Whether the file has bytes to map (an empty file renders no mapping).
pub fn has_mappable_bytes(file: &std::fs::File) -> bool {
    file.metadata().is_ok_and(|metadata| metadata.len() != 0)
}

/// The kernel-rendered maps key for one opened fd: mmap one page
/// (`PROT_READ`, `MAP_PRIVATE`, never `PROT_EXEC`) and read this process's
/// own maps line for that address. `None` is inconclusive and always
/// refuses.
pub fn kernel_maps_key_for(
    file: &std::fs::File,
    budget: &mut dyn ProbeBudget,
) -> Option<MapsFileKey> {
    if !has_mappable_bytes(file) {
        return None;
    }
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let len = usize::try_from(page).unwrap_or(4096).max(1);
    // SAFETY: one private read-only page of a borrowed valid fd at
    // offset 0; never PROT_EXEC; unmapped by the guard below.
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
        return None;
    }
    let _mapping = crate::file::map_files::ProbeMapping { base, len };
    read_self_maps_key_for(base as u64, budget)
}

/// The kernel-rendered key for the mapping containing `addr` in this
/// process's own maps. Charged through `budget` (one unit per chunk and per
/// line, bytes recorded) and stops at the mapping's line.
pub fn read_self_maps_key_for(addr: u64, budget: &mut dyn ProbeBudget) -> Option<MapsFileKey> {
    let mut reader = std::fs::File::open("/proc/self/maps").ok()?;
    read_self_maps_key_for_reader(addr, budget, &mut reader)
}

/// Bound on consecutive `EINTR` reports from one maps read: a signal
/// storm (or a hostile reader) reports `Interrupted` forever, so the
/// reader stops instead of spinning. Ports
/// `MAX_CONSECUTIVE_INTERRUPTED_READS` (`crates/manifest/src/io_capped.rs`;
/// the differential probe suite pins the two equal).
pub const MAX_CONSECUTIVE_INTERRUPTED_READS: u32 = 100;

/// [`read_self_maps_key_for`] over an explicit maps input: the same
/// bounded, budget-charged, stop-at-match read line by line.
/// Production passes its own `/proc/self/maps`; tests pass padded
/// inputs to prove the proof range without touching the host maps.
pub fn read_self_maps_key_for_reader(
    addr: u64,
    budget: &mut dyn ProbeBudget,
    reader: &mut dyn std::io::Read,
) -> Option<MapsFileKey> {
    let mut operation_bytes = 0u64;
    let mut pending = Vec::new();
    let mut chunk = vec![0u8; 4096];
    let mut interrupted = 0u32;
    loop {
        if budget.probe_expired() {
            return None;
        }
        let allowed = budget.probe_allowed_io(operation_bytes, chunk.len());
        if allowed == 0 {
            return None;
        }
        if !budget.probe_spend() {
            return None;
        }
        let read = match reader.read(&mut chunk[..allowed]) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                // A signal storm (or a hostile reader) reports EINTR
                // forever; stop after the same bound as every
                // positional read loop instead of spinning.
                interrupted = interrupted.saturating_add(1);
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return None;
                }
                continue;
            }
            Err(_) => return None,
        };
        interrupted = 0;
        // A hostile reader may report past the offered slice: clamp
        // to the bytes actually offered, never panic the slice below.
        let read = read.min(allowed);
        budget.probe_record_io(read);
        operation_bytes = operation_bytes.saturating_add(read as u64);
        if read == 0 {
            if pending.is_empty() {
                return None;
            }
            return parse_probed_maps_line(&pending, addr).ok().flatten();
        }
        pending.extend_from_slice(&chunk[..read]);
        while let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            if !budget.probe_spend() {
                return None;
            }
            match parse_probed_maps_line(&line[..line.len() - 1], addr) {
                Ok(Some(key)) => return Some(key),
                Ok(None) => {}
                Err(()) => return None,
            }
        }
        // A real maps line is hundreds of bytes; a megabyte without a
        // newline is not one. Fail closed instead of buffering on.
        if pending.len() > 1024 * 1024 {
            return None;
        }
    }
}

/// Whether one opened fd may stand for a maps identity: equal keys accept
/// without consulting the probe; a split identity accepts only when the
/// kernel renders this exact fd at the maps key.
pub fn opened_file_matches_maps(
    file: &std::fs::File,
    fd_key: MapsFileKey,
    maps_key: MapsFileKey,
    budget: &mut dyn ProbeBudget,
    probe: &impl SelfMappingProbe,
) -> bool {
    if fd_key == maps_key {
        return true;
    }
    if !probe.fd_is_on_overlayfs(file) && !probe.fd_is_on_btrfs(file) {
        return false;
    }
    if !has_mappable_bytes(file) {
        return false;
    }
    probe
        .kernel_maps_key(file, budget)
        .is_some_and(|probed| probed == maps_key)
}

/// Whether one opened fd may stand for a maps identity when mount
/// resolution is impossible (neither the target nor the observer table
/// names the fd's mount): equal keys accept; otherwise the kernel's own
/// rendering of this exact fd decides. Unlike
/// [`opened_file_matches_maps`] this consults the probe beyond
/// overlayfs: a btrfs subvolume file renders its filesystem device in
/// maps while `fstat` reports the subvolume's anonymous device, and
/// only the kernel can bridge the two. The caller must have proven the
/// fd is the VMA's file first (the held-vs-range proof) — this compares
/// renderings against the maps key, it does not identify files across
/// subvolumes. An inconclusive probe always refuses.
pub fn unresolved_fd_matches_maps(
    file: &std::fs::File,
    fd_key: MapsFileKey,
    maps_key: MapsFileKey,
    budget: &mut dyn ProbeBudget,
) -> bool {
    if fd_key == maps_key {
        return true;
    }
    KernelSelfMappingProbe
        .kernel_maps_key(file, budget)
        .is_some_and(|probed| probed == maps_key)
}

/// What the self-mapping probe decided about one held fd: how the kernel
/// renders this exact fd in maps against the fd's own key. The pin-time
/// drain needs the full answer — a bare `None` cannot tell "the rendering
/// agrees" from "the probe could not decide" — while the snapshot retry
/// only needs the [`SelfMappedFallback::Split`] key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfMappedFallback {
    /// The kernel renders this exact fd at a different key: retry there.
    Split(MapsFileKey),
    /// The rendering agrees with the fd key, or no split is possible (neither
    /// overlayfs nor btrfs, or no mappable bytes to render): no retry, nothing
    /// to disclose.
    Agrees,
    /// The fd may split but the probe could not decide (budget spent, mmap
    /// or maps read failed, or a stat call failed): no retry, and the pin
    /// discloses it.
    Inconclusive,
}

/// Whether `fstatfs` fails on `file`: the filesystem-membership
/// answers are untrustworthy then (a failing call reports every file
/// as off-overlay and off-btrfs). Ports `fstatfs_failed`
/// (`crates/manifest/src/identity/mapping.rs`): only the status is
/// read. Private: only the fallback decision consults it.
fn fstatfs_failed(file: &std::fs::File) -> bool {
    let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fstatfs` fills `buf` for a valid fd; only the status is read.
    unsafe { libc::fstatfs(file.as_raw_fd(), buf.as_mut_ptr()) != 0 }
}

/// [`self_mapped_fallback_key`] with the full probe answer, so the caller
/// can tell an agreeing rendering from an inconclusive probe. Same
/// consultation order and budget charges as the key-only form.
/// Stat failures fail closed: the filesystem answers below collapse
/// errors to `false`, so a failed metadata or `fstatfs` is
/// [`SelfMappedFallback::Inconclusive`] (disclosed), never
/// [`SelfMappedFallback::Agrees`].
pub fn self_mapped_fallback_detailed(
    file: &std::fs::File,
    fd_key: MapsFileKey,
    budget: &mut dyn ProbeBudget,
    probe: &impl SelfMappingProbe,
) -> SelfMappedFallback {
    if file.metadata().is_err() || fstatfs_failed(file) {
        return SelfMappedFallback::Inconclusive;
    }
    if !probe.fd_is_on_overlayfs(file) && !probe.fd_is_on_btrfs(file) {
        return SelfMappedFallback::Agrees;
    }
    if !has_mappable_bytes(file) {
        return SelfMappedFallback::Agrees;
    }
    match probe.kernel_maps_key(file, budget) {
        None => SelfMappedFallback::Inconclusive,
        Some(probed) if probed != fd_key => SelfMappedFallback::Split(probed),
        Some(_) => SelfMappedFallback::Agrees,
    }
}

/// The maps key to retry a snapshot with when an overlay or btrfs fd's own key
/// found no mapping: `None` unless the kernel renders this exact fd at a
/// *different* key, so a pointless same-key retry never runs.
pub fn self_mapped_fallback_key(
    file: &std::fs::File,
    fd_key: MapsFileKey,
    budget: &mut dyn ProbeBudget,
    probe: &impl SelfMappingProbe,
) -> Option<MapsFileKey> {
    match self_mapped_fallback_detailed(file, fd_key, budget, probe) {
        SelfMappedFallback::Split(probed) => Some(probed),
        SelfMappedFallback::Agrees | SelfMappedFallback::Inconclusive => None,
    }
}

fn split_field(field: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let position = field.iter().position(|byte| *byte == separator)?;
    Some((&field[..position], &field[position + 1..]))
}

fn parse_hex_field(field: &[u8]) -> Option<u64> {
    if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    std::str::from_utf8(field)
        .ok()
        .and_then(|text| u64::from_str_radix(text, 16).ok())
}

fn parse_decimal_field(field: &[u8]) -> Option<u64> {
    if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // The digit pre-check above already rejected `+`, which `parse` accepts.
    std::str::from_utf8(field)
        .ok()
        .and_then(|text| text.parse().ok())
}

/// Parse one `/proc/self/maps` line for the self-mapping probe: `Ok(Some)`
/// when the line's range contains `addr`, `Ok(None)` for any other
/// well-formed line, `Err(())` when the line is malformed. Malformed fails
/// closed — an unparseable line could be the mapping's own. Private: only
/// the probe's own reader consults it.
fn parse_probed_maps_line(line: &[u8], addr: u64) -> Result<Option<MapsFileKey>, ()> {
    // <start>-<end> <perms> <offset> <major:minor hex> <inode decimal> [path]
    let mut fields = line
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty());
    let range = fields.next().ok_or(())?;
    fields.next().ok_or(())?;
    fields.next().ok_or(())?;
    let device = fields.next().ok_or(())?;
    let inode = fields.next().ok_or(())?;
    let (start, end) = split_field(range, b'-').ok_or(())?;
    let (major, minor) = split_field(device, b':').ok_or(())?;
    let start = parse_hex_field(start).ok_or(())?;
    let end = parse_hex_field(end).ok_or(())?;
    if start >= end {
        return Err(());
    }
    let major = parse_hex_field(major).ok_or(())?;
    let minor = parse_hex_field(minor).ok_or(())?;
    let inode = parse_decimal_field(inode).ok_or(())?;
    if start <= addr && addr < end {
        Ok(Some(MapsFileKey::from_row(major, minor, inode)))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbounded_budget_never_refuses() {
        let mut budget = UnboundedProbeBudget;
        assert!(!budget.probe_expired());
        assert_eq!(budget.probe_allowed_io(0, 4096), 4096);
        assert_eq!(budget.probe_allowed_io(u64::MAX, 7), 7);
        assert!(budget.probe_spend());
        budget.probe_record_io(4096);
    }

    #[test]
    fn fallback_key_maps_only_the_split() {
        struct Fixed(Option<MapsFileKey>);
        impl SelfMappingProbe for Fixed {
            fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
                true
            }
            fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
                false
            }
            fn kernel_maps_key(
                &self,
                _file: &std::fs::File,
                _budget: &mut dyn ProbeBudget,
            ) -> Option<MapsFileKey> {
                self.0
            }
        }
        let dir = std::env::temp_dir().join(format!("p11scope-probe-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.so");
        std::fs::write(&path, "x").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let fd = MapsFileKey::from_row(0, 41, 7);
        let mut budget = UnboundedProbeBudget;
        // Same key: agrees, no retry.
        assert_eq!(
            self_mapped_fallback_key(&file, fd, &mut budget, &Fixed(Some(fd))),
            None
        );
        // Split: retry at the rendered key.
        let rendered = MapsFileKey::from_row(0, 21, 7);
        assert_eq!(
            self_mapped_fallback_key(&file, fd, &mut budget, &Fixed(Some(rendered))),
            Some(rendered)
        );
        // Inconclusive: no retry.
        assert_eq!(
            self_mapped_fallback_key(&file, fd, &mut budget, &Fixed(None)),
            None
        );
        std::fs::remove_file(&path).ok();
    }
}
