//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! fd/mount/maps identity: fstatfs membership, the kernel-rendered
//! maps key, and the self-mapped fallback decision.

#[cfg(feature = "identify")]
use super::{BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC};
#[cfg(feature = "identify")]
use super::{ProbeBudget, SelfMappingProbe};
#[cfg(feature = "identify")]
use crate::maps::{Device, ObjectKey};
#[cfg(feature = "identify")]
use scopekit_heldfile::MAX_CONSECUTIVE_INTERRUPTED_READS;
#[cfg(feature = "identify")]
use std::os::fd::AsRawFd as _;

/// The `fstatfs` filesystem magic for `file`, or the error: the one
/// checked read behind the overlay/btrfs membership answers. Callers
/// that must tell "not on this filesystem" from "could not ask" use
/// this (or the checked probe methods); the plain boolean answers
/// below collapse errors to `false`.
#[cfg(feature = "identify")]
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
#[cfg(feature = "identify")]
pub fn fd_is_on_overlayfs(file: &std::fs::File) -> bool {
    fd_fstatfs_type(file).is_ok_and(|magic| magic == OVERLAYFS_SUPER_MAGIC)
}

/// Whether `file` was reached directly on btrfs (`fstatfs` magic). Through
/// overlay the magic reads overlay, never btrfs, so the two answers are
/// exclusive in practice. Fail-closed like the overlay check.
#[cfg(feature = "identify")]
pub fn fd_is_on_btrfs(file: &std::fs::File) -> bool {
    fd_fstatfs_type(file).is_ok_and(|magic| magic & 0xffff_ffff == BTRFS_SUPER_MAGIC)
}

#[cfg(feature = "identify")]
pub fn has_mappable_bytes(file: &std::fs::File) -> bool {
    file.metadata().is_ok_and(|metadata| metadata.len() != 0)
}

/// The kernel-rendered maps key for one opened fd: mmap one page
/// (`PROT_READ`, `MAP_PRIVATE`, never `PROT_EXEC`) and read this process's
/// own maps line for that address. `None` is inconclusive and always
/// refuses.
#[cfg(feature = "identify")]
pub fn kernel_maps_key_for(
    file: &std::fs::File,
    budget: &mut dyn ProbeBudget,
) -> Option<ObjectKey> {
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
    let _mapping = MappedProbe { base, len };
    read_self_maps_key_for(base as u64, budget)
}

/// One private read-only page of an already-opened fd, unmapped on drop —
/// including every error path out of the probe.
#[cfg(feature = "identify")]
struct MappedProbe {
    base: *mut libc::c_void,
    len: usize,
}

#[cfg(feature = "identify")]
impl Drop for MappedProbe {
    fn drop(&mut self) {
        // SAFETY: the probe mapped exactly this range with mmap, owns it
        // exclusively, and Drop runs once.
        unsafe {
            libc::munmap(self.base, self.len);
        }
    }
}

/// The kernel-rendered key for the mapping containing `addr` in this
/// process's own maps. Charged through `budget` (one unit per chunk and per
/// line, bytes recorded) and stops at the mapping's line.
#[cfg(feature = "identify")]
pub fn read_self_maps_key_for(addr: u64, budget: &mut dyn ProbeBudget) -> Option<ObjectKey> {
    let mut reader = std::fs::File::open("/proc/self/maps").ok()?;
    read_self_maps_key_for_reader(addr, budget, &mut reader)
}

/// [`read_self_maps_key_for`] over an explicit maps input: the same
/// bounded, budget-charged, stop-at-match read line by line.
/// Production passes its own `/proc/self/maps`; tests pass padded
/// inputs to prove the proof range without touching the host maps.
#[cfg(feature = "identify")]
pub fn read_self_maps_key_for_reader(
    addr: u64,
    budget: &mut dyn ProbeBudget,
    reader: &mut dyn std::io::Read,
) -> Option<ObjectKey> {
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
#[cfg(feature = "identify")]
pub fn opened_file_matches_maps(
    file: &std::fs::File,
    fd_key: ObjectKey,
    maps_key: ObjectKey,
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

/// What the self-mapping probe decided about one held fd: how the kernel
/// renders this exact fd in maps against the fd's own key. The pin-time
/// drain needs the full answer — a bare `None` cannot tell "the rendering
/// agrees" from "the probe could not decide" — while the snapshot retry
/// only needs the [`SelfMappedFallback::Split`] key.
#[cfg(feature = "identify")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfMappedFallback {
    /// The kernel renders this exact fd at a different key: retry there.
    Split(ObjectKey),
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
/// as off-overlay and off-btrfs). Only the status is read.
#[cfg(feature = "identify")]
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
#[cfg(feature = "identify")]
pub fn self_mapped_fallback_detailed(
    file: &std::fs::File,
    fd_key: ObjectKey,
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
#[cfg(feature = "identify")]
pub fn self_mapped_fallback_key(
    file: &std::fs::File,
    fd_key: ObjectKey,
    budget: &mut dyn ProbeBudget,
    probe: &impl SelfMappingProbe,
) -> Option<ObjectKey> {
    match self_mapped_fallback_detailed(file, fd_key, budget, probe) {
        SelfMappedFallback::Split(probed) => Some(probed),
        SelfMappedFallback::Agrees | SelfMappedFallback::Inconclusive => None,
    }
}

#[cfg(feature = "identify")]
fn split_field(field: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let position = field.iter().position(|byte| *byte == separator)?;
    Some((&field[..position], &field[position + 1..]))
}

#[cfg(feature = "identify")]
fn parse_hex_field(field: &[u8]) -> Option<u64> {
    if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    std::str::from_utf8(field)
        .ok()
        .and_then(|text| u64::from_str_radix(text, 16).ok())
}

#[cfg(feature = "identify")]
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
#[cfg(feature = "identify")]
pub(crate) fn parse_probed_maps_line(line: &[u8], addr: u64) -> Result<Option<ObjectKey>, ()> {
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
        Ok(Some(ObjectKey {
            device: Device { major, minor },
            inode,
        }))
    } else {
        Ok(None)
    }
}
