//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Per-object identity for manifest-reuse decisions. A manifest may only be
//! reused against a file whose identity matches (Gate G1: reuse refused on
//! content mismatch). Whole-file SHA-256 is authoritative; a GNU build ID is
//! retained as producer-supplied evidence. Non-ELF/unreadable input is
//! explicitly not reusable.
//!
//! v0.8.0: no per-object size cap remains. Identity reads the file once
//! through the caller's reader and parses from those bytes (never a
//! mapping: watched files must not be mapped); any remaining allowance
//! is enforced incrementally by the caller's reader as a time/progress
//! budget with a named gap, never as a size refusal.

#[cfg(feature = "identify")]
use object::Object as _;
use serde::{Deserialize, Serialize};

#[cfg(feature = "identify")]
pub use self::bounded::*;

#[cfg(feature = "identify")]
mod bounded;
#[cfg(feature = "identify")]
use sha2::{Digest as _, Sha256};
#[cfg(feature = "identify")]
use std::os::unix::fs::FileExt as _;
#[cfg(feature = "identify")]
use std::path::Path;

#[cfg(feature = "identify")]
use crate::elf::{
    DUPLICATE_FLOOD_REFUSAL, ElfAbi, ExportWalk, MAX_BOUNDED_PROOF_BYTES, classified_object,
    classified_validated_object, exports_matching_in_object, exports_proof_within_prefix,
    found_exports_resolve_within_prefix, function_starts_in_object, read_table_bounds_with,
    validated_segment_ranges,
};
#[cfg(feature = "identify")]
use crate::elf_hash::ProofMeter;
#[cfg(feature = "identify")]
use crate::io_capped::{MAX_CONSECUTIVE_INTERRUPTED_READS, loop_read_capped_at};
#[cfg(feature = "identify")]
use crate::maps::ObjectKey;
#[cfg(feature = "identify")]
use crate::ranged::ranged_exports_authoritative;

#[cfg(feature = "identify")]
mod mapping;
#[cfg(feature = "identify")]
mod proof_gaps;
#[cfg(feature = "identify")]
pub use mapping::{
    SelfMappedFallback, fd_fstatfs_type, fd_is_on_btrfs, fd_is_on_overlayfs, has_mappable_bytes,
    kernel_maps_key_for, opened_file_matches_maps, read_self_maps_key_for,
    read_self_maps_key_for_reader, self_mapped_fallback_detailed, self_mapped_fallback_key,
};
#[cfg(all(test, feature = "identify"))]
mod tests;

#[cfg(feature = "identify")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MappingFileKey {
    /// The fd's mount identity from `/proc/self/fdinfo`. Zero for lexical
    /// map-derived values that have no opened fd and are therefore not
    /// comparable, and for a proven opened fd whose mount row is
    /// unresolvable (an honestly unknown id); never compare mount ids
    /// across that boundary.
    pub mount_id: u64,
    pub device_major: u64,
    pub device_minor: u64,
    pub inode: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    GnuBuildId,
    Sha256,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectIdentity {
    pub kind: IdentityKind,
    /// Hex digest; `None` only when `kind == Unavailable`.
    pub value: Option<String>,
    /// Whole-file cryptographic identity used for authorization. GNU build IDs
    /// remain useful evidence but are producer-chosen and cannot authenticate
    /// a byte-identical safe copy on their own.
    pub sha256: Option<String>,
    /// Whether a manifest may be reused against a file with this identity.
    pub reusable: bool,
    pub note: Option<String>,
}

/// Bound on an accepted GNU build ID: 64 bytes (128 hex chars). Real
/// linkers emit at most 32 bytes (20 measured max over 6,356 system
/// ELFs), so longer or empty IDs are not GNU build-ID identities:
/// the inspection falls back to SHA-256 with a note instead of
/// retaining an unbounded producer-chosen string or emitting an
/// identity the manifest round-trip refuses.
#[cfg(feature = "identify")]
pub const MAX_BUILD_ID_BYTES: usize = 64;

#[cfg(feature = "identify")]
pub fn identify(path: &Path) -> ObjectIdentity {
    match open_object(path).and_then(|file| inspect_file(&file)) {
        Ok(inspected) => inspected.identity,
        Err(note) => unavailable(note),
    }
}

#[cfg(feature = "identify")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedObject {
    pub identity: ObjectIdentity,
    pub executable_ranges: Vec<(u64, u64)>,
    pub abi: ElfAbi,
    /// `.dynsym` exports of the names the caller asked for, as
    /// `(name, file offset)` in dynsym order — the same walk and the
    /// export whitelist as [`crate::elf::exports_matching`] (defined
    /// `STT_FUNC`/`STT_GNU_IFUNC`, global or weak, default or
    /// protected visibility, nonzero value). Read from the bytes
    /// already hashed, so it costs no I/O. Empty when nothing was
    /// asked for.
    pub exports: Vec<(String, u64)>,
    /// The `STT_FUNC` definitions among [`Self::exports`]: the only
    /// offsets that may witness a function table. An `STT_GNU_IFUNC`
    /// entry counts in `exports` (ruling D presence) but its offset
    /// names its resolver, never the function.
    pub definition_exports: Vec<(String, u64)>,
    /// A 3.x interface getter name (`C_GetInterface`/`C_GetInterfaceList`)
    /// appears among the image's dynamic symbols in any symbol type —
    /// including shapes the export whitelist excludes from `exports`
    /// (absolute, TLS, hidden). False when nothing was asked for (no
    /// walk ran).
    pub getter_present: bool,
    /// Sticky: the exports walk skipped a symbol it could not read
    /// (unreadable name) or translate (a wanted definition outside every
    /// segment), so `exports` may be incomplete.
    pub witness_fault: bool,
    /// File offsets of proven function entries (every `STT_FUNC`
    /// definition plus every `.eh_frame_hdr` FDE start resolving
    /// through an executable segment), sorted and deduplicated. The
    /// target-safety witness for uncorroborated table entries: a uprobe
    /// is only placed at an offset in this set (or at an export-agreed
    /// offset) or the entry is refused. Empty when the object carries
    /// no symbol or unwind proof.
    pub function_starts: Vec<u64>,
}

#[cfg(feature = "identify")]
impl InspectedObject {
    pub fn contains_executable_offset(&self, offset: u64) -> bool {
        self.executable_ranges
            .iter()
            .any(|(start, end)| *start <= offset && offset < *end)
    }
}

/// An [`open_object`] failure with the open(2)-family errno preserved
/// when the failure came from opening (fix6 A3): type refusals carry
/// `None` and never classify as exhaustion.
#[cfg(feature = "identify")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenObjectError {
    pub reason: String,
    pub errno: Option<i32>,
}

/// Opens a filesystem object for [`inspect_file`]: returns an open file
/// description for exactly the object the identity refers to, or a
/// `String` reason the caller reports. Forwarded to
/// `scopekit_heldfile::open_object`; reasons are identical.
#[cfg(feature = "identify")]
pub fn open_object(path: &Path) -> Result<std::fs::File, String> {
    scopekit_heldfile::open_object(path).map_err(|error| error.reason().to_owned())
}

/// [`open_object`] with the open errno preserved: identical reasons,
/// plus the errno for handle-exhaustion classification. Forwarded to
/// `scopekit_heldfile::open_object`; reasons and errnos are identical.
#[cfg(feature = "identify")]
pub fn open_object_errno(path: &Path) -> Result<std::fs::File, OpenObjectError> {
    scopekit_heldfile::open_object(path).map_err(|error| OpenObjectError {
        reason: error.reason().to_owned(),
        errno: error.errno(),
    })
}

/// Returns the device/inode tuple rendered for this fd's mappings in
/// `/proc/*/maps`. On filesystems such as btrfs, `st_dev` can be an anonymous
/// subvolume device while maps reports the containing mount's device.
#[cfg(feature = "identify")]
pub fn mapping_file_key(file: &std::fs::File) -> Result<MappingFileKey, String> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|error| format!("reading mount table failed: {error}"))?;
    mapping_file_key_in_mountinfo(file, &mountinfo)
}

/// The mount ID an opened fd was opened through, from its fdinfo
/// (`mnt_id:`): the key every mount-table resolution matches exactly.
/// Split out so metered callers scan in strides without duplicating
/// the lookup; the error strings stay this function's, shared by all
/// resolutions.
#[cfg(feature = "identify")]
pub fn fd_mount_id(file: &std::fs::File) -> Result<String, String> {
    use std::os::unix::io::AsRawFd as _;

    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
        .map_err(|error| format!("reading fd mount identity failed: {error}"))?;
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:\t"))
        .map(str::to_string)
        .ok_or_else(|| "fd mount identity is missing".to_string())
}

/// Resolves an opened fd's mount ID in the mount table of the process view
/// through which it was opened. Mount IDs name mounts, not global devices, so a
/// foreign `/proc/<pid>/root` fd must not be resolved through the observer's table.
#[cfg(feature = "identify")]
pub fn mapping_file_key_in_mountinfo(
    file: &std::fs::File,
    mountinfo: &str,
) -> Result<MappingFileKey, String> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    let mount_id = fd_mount_id(file)?;
    let parsed_mount_id = mount_id
        .parse()
        .map_err(|_| format!("invalid fd mount identity {mount_id:?}"))?;
    let device = mountinfo
        .lines()
        .find_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            (fields.next()? == mount_id)
                .then(|| fields.nth(1))
                .flatten()
        })
        .ok_or_else(|| format!("fd mount {mount_id} is missing from the mount table"))?;
    let (major, minor) = device
        .split_once(':')
        .ok_or_else(|| format!("invalid mount device {device:?}"))?;
    Ok(MappingFileKey {
        mount_id: parsed_mount_id,
        device_major: major
            .parse()
            .map_err(|_| format!("invalid mount device {device:?}"))?,
        device_minor: minor
            .parse()
            .map_err(|_| format!("invalid mount device {device:?}"))?,
        inode: metadata.ino(),
    })
}

/// True when `error` is the missing-mount-id failure from
/// [`mapping_file_key_in_mountinfo`] — the only resolution failure a
/// mount-table re-read can heal (mount churn races the first read). Matches
/// the wrapped form too (`mapping identity unavailable: ...`); no other
/// constructor emits the substring.
#[cfg(feature = "identify")]
pub fn is_missing_mount_id_error(error: &str) -> bool {
    error.contains("is missing from the mount table")
}

/// Pins the pathname without invoking device/FIFO open semantics, verifies
/// the pinned inode is regular, then obtains a readable descriptor for that
/// same inode. Normal provider symlinks remain supported safely.
/// Forwarded to `scopekit_heldfile::open_regular`; reasons are identical.
#[cfg(feature = "identify")]
pub fn open_regular(path: &Path) -> Result<std::fs::File, String> {
    scopekit_heldfile::open_regular(path).map_err(|error| error.reason().to_owned())
}

/// [`open_regular`] with the open errno preserved: identical reasons,
/// plus the errno for handle-exhaustion classification. Forwarded to
/// `scopekit_heldfile::open_regular`; reasons and errnos are identical.
#[cfg(feature = "identify")]
pub fn open_regular_errno(path: &Path) -> Result<std::fs::File, OpenObjectError> {
    scopekit_heldfile::open_regular(path).map_err(|error| OpenObjectError {
        reason: error.reason().to_owned(),
        errno: error.errno(),
    })
}

#[cfg(feature = "identify")]
pub fn inspect_file(file: &std::fs::File) -> Result<InspectedObject, String> {
    inspect_file_with_reader(file, |file, bytes, offset| file.read_at(bytes, offset))
}

/// Inspect one object while letting a caller enforce accounting at each actual read.
#[cfg(feature = "identify")]
pub fn inspect_file_with_reader(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<InspectedObject, String> {
    inspect_file_with_reader_exporting(file, reader, &[])
}

/// Identity for a parsed object with a whole-file SHA-256: the GNU
/// build ID when exactly one valid one is present (1..=64 bytes),
/// else the digest with a note. Shared by the whole-file and bounded
/// inspections so both report the same identities for complete bytes.
// object reads the build-id from PT_NOTE program headers too, so a
// stripped section table does not lose it (review finding, 2026-08-11).
#[cfg(feature = "identify")]
fn identify_parsed_object(object: &object::File<'_>, sha256: &str) -> ObjectIdentity {
    match object.build_id() {
        Ok(Some(id)) if id.is_empty() || id.len() > MAX_BUILD_ID_BYTES => ObjectIdentity {
            kind: IdentityKind::Sha256,
            value: Some(sha256.to_string()),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: Some(format!(
                "GNU build-id is {} bytes (expected 1..={MAX_BUILD_ID_BYTES}); using SHA-256",
                id.len()
            )),
        },
        Ok(Some(id)) => ObjectIdentity {
            kind: IdentityKind::GnuBuildId,
            value: Some(hex(id)),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: None,
        },
        Ok(None) => ObjectIdentity {
            kind: IdentityKind::Sha256,
            value: Some(sha256.to_string()),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: None,
        },
        Err(error) => ObjectIdentity {
            kind: IdentityKind::Sha256,
            value: Some(sha256.to_string()),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: Some(format!("build-id read failed: {error}")),
        },
    }
}

/// [`inspect_file_with_reader`] that also records the `.dynsym` definitions
/// of `wanted` (see [`InspectedObject::exports`]) from the same bytes.
#[cfg(feature = "identify")]
pub fn inspect_file_with_reader_exporting(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
) -> Result<InspectedObject, String> {
    // One bounded read through the caller's reader (which charges its
    // own time/progress budget and reports read failures): the digest
    // and the parse share these bytes, so read errors keep their
    // historical precedence over parse errors below. Never a mapping:
    // files the instance hooks already watch must not be mapped by the
    // observer, and a truncation landing mid-parse must surface a
    // catchable error, never SIGBUS. Callers keep their pin-before/after
    // discipline around this call. The digest streams over the same
    // chunks the parse accumulates, so no second pass reads the file.
    let (data, digest) = read_object_bytes_with_digest(file, reader)?;
    // The shared validated parse: corrupt segment ranges refuse here, before
    // the export walk below; the executable ranges arrive validated with it.
    let (object, abi, executable_ranges) = classified_validated_object(&data)?;
    let sha256 = hex(&digest);
    let identity = identify_parsed_object(&object, &sha256);
    let walk = if wanted.is_empty() {
        ExportWalk::default()
    } else {
        exports_matching_in_object(&object, wanted)
    };
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    let function_starts = function_starts_in_object(&object)?;
    Ok(InspectedObject {
        identity,
        executable_ranges,
        abi,
        exports: walk.exports,
        definition_exports: walk.definition_exports,
        getter_present: walk.getter_present,
        witness_fault: walk.witness_fault,
        function_starts,
    })
}

/// Reads the whole held object through positional reads. Forwarded to
/// `scopekit_heldfile::read_object_bytes`; bytes and reasons are identical.
#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes(file: &std::fs::File) -> Result<Vec<u8>, String> {
    scopekit_heldfile::read_object_bytes(file).map_err(|error| error.reason().to_owned())
}

/// Outcome of a length-capped object read: either the complete
/// bytes (EOF at or under the cap, with a pre/post pin agreeing the
/// file did not change under the read) or the retained capped prefix
/// (the read reached past the cap, so the file exceeds it or grew
/// past it mid-read). The digest is `Some` only when the caller
/// asked for it ([`read_object_bytes_capped_with_digest`]) and the
/// bytes are pin-stable; facts queries skip the hash and see `None`.
/// The over-cap bytes never carry a digest: capped bytes are not
/// the file's identity.
#[cfg(feature = "identify")]
pub(crate) enum CappedRead {
    Complete {
        data: Vec<u8>,
        digest: Option<[u8; 32]>,
    },
    OverCap {
        prefix: Vec<u8>,
    },
}

/// Reads the object through `reader` with the byte bound enforced at
/// the read call itself: at most `cap + 1` bytes are ever retained,
/// and the `+1` only witnesses over-cap (it is not kept). No length
/// comes from stat — the loop ends at EOF (`Ok(0)`), at a reader
/// refusal, or past the cap — so a file that grows mid-read cannot
/// grow the retention: growth surfaces as [`CappedRead::OverCap`],
/// never as an unbounded `Vec`. A size/mtime/ctime pin taken before
/// and after the read refuses torn reads by name. No identity digest
/// is hashed: facts and snapshot queries parse these bytes without
/// identifying the file, and hashing everything they touch costs a
/// full extra pass (an 11 MiB library hashes for 280 ms in a debug
/// build). Callers that identify the bytes use
/// [`read_object_bytes_capped_with_digest`]. Interrupted reads retry
/// up to [`MAX_CONSECUTIVE_INTERRUPTED_READS`] consecutive
/// interrupts; past that the read fails instead of spinning.
/// Short nonzero reads continue at the new offset; a reader reporting
/// more than it was offered is clamped to what it was offered.
#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes_capped(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    cap: u64,
) -> Result<CappedRead, String> {
    read_object_bytes_capped_inner(file, reader, cap, false)
}

/// The digesting capped read: same bound, pin and torn-read refusal
/// as [`read_object_bytes_capped`], plus a SHA-256 over the retained
/// bytes for the caller's file identity. Only pin-stable bytes earn
/// a digest; over-cap bytes never do.
#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes_capped_with_digest(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    cap: u64,
) -> Result<CappedRead, String> {
    read_object_bytes_capped_inner(file, reader, cap, true)
}

/// The size/timestamp pin bracketing a capped read: length plus
/// mtime/ctime with nanoseconds.
#[cfg(feature = "identify")]
fn read_pin(metadata: &std::fs::Metadata) -> (u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt as _;
    (
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

/// Whether the retained over-cap head still matches the settled
/// file: re-reads the head through the caller's reader and compares
/// chunk by chunk (one megabyte of scratch, never a second full
/// retention), then re-pins — a file that moves again under the
/// re-read is torn, never intact. Only a proven-intact head keeps
/// its prefix proof; anything else fails closed to torn.
#[cfg(feature = "identify")]
fn overcap_head_intact(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    head: &[u8],
    pin_now: (u64, i64, i64, i64, i64),
) -> Result<bool, String> {
    let mut slot = vec![0u8; 1024 * 1024];
    for (index, chunk) in head.chunks(1024 * 1024).enumerate() {
        let at = (index as u64).saturating_mul(1024 * 1024);
        let (moved, error) = loop_read_capped_at(&mut slot[..chunk.len()], at, |window, at| {
            reader(file, window, at)
        });
        if error.is_some() || moved != chunk.len() || &slot[..chunk.len()] != chunk {
            return Ok(false);
        }
    }
    let again = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    Ok(read_pin(&again) == pin_now)
}

#[cfg(feature = "identify")]
fn read_object_bytes_capped_inner(
    file: &std::fs::File,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    cap: u64,
    want_digest: bool,
) -> Result<CappedRead, String> {
    // A capped read needs a real cap: u64::MAX would disable
    // over-cap detection, so refuse it loudly rather than read
    // unbounded.
    debug_assert!(cap < u64::MAX, "a capped read needs a real cap");
    let before = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    if !before.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let pin = read_pin(&before);
    let mut interrupted = 0u32;
    let cap_len = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut digest = want_digest.then(Sha256::new);
    let mut data = Vec::new();
    loop {
        let done = data.len();
        if done > cap_len {
            data.truncate(cap_len);
            // The closing pin runs before an over-cap return too: a
            // prefix retained before a mid-read rewrite is torn proof
            // input, never a prefix to parse. Growth that leaves the
            // retained head intact still proves — but only after the
            // head re-validates against the settled file, never on
            // the pin mismatch alone.
            let after = file
                .metadata()
                .map_err(|error| format!("metadata failed: {error}"))?;
            let pin_now = read_pin(&after);
            if pin_now != pin && !overcap_head_intact(file, &mut reader, &data, pin_now)? {
                return Err("file changed during read; whole-file identity unproven".into());
            }
            return Ok(CappedRead::OverCap { prefix: data });
        }
        let want = (cap_len.saturating_add(1).saturating_sub(done)).min(1024 * 1024);
        data.resize(done + want, 0);
        let read = match reader(file, &mut data[done..], done as u64) {
            Ok(read) => {
                interrupted = 0;
                read.min(want)
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                data.truncate(done);
                interrupted += 1;
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return Err(format!("read failed: {error}"));
                }
                continue;
            }
            Err(error) => {
                data.truncate(done);
                return Err(format!("read failed: {error}"));
            }
        };
        if read == 0 {
            data.truncate(done);
            break;
        }
        data.truncate(done + read);
        if let Some(running) = digest.as_mut() {
            running.update(&data[done..done + read]);
        }
    }
    let after = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    if read_pin(&after) != pin {
        return Err("file changed during read; whole-file identity unproven".into());
    }
    Ok(CappedRead::Complete {
        data,
        digest: digest.map(|running| running.finalize().into()),
    })
}
/// Whether `offset` is at end-of-file: one positioned byte read
/// outside any allowance. A bounding reader whose allowance is
/// exhausted uses this to tell a clean end from a shortfall: the
/// whole-read loop terminates on a zero read, so an exactly-spent
/// allowance must still return `Ok(0)` at EOF instead of refusing
/// the terminating probe. I/O errors propagate. Forwarded to
/// `scopekit_heldfile::eof_at`.
#[cfg(feature = "identify")]
pub fn eof_at(file: &std::fs::File, offset: u64) -> std::io::Result<bool> {
    scopekit_heldfile::eof_at(file, offset)
}

/// Reads the whole object through `reader`, returning the bytes with
/// the SHA-256 the same chunks streamed into. Callers that only need
/// the bytes drop the digest.
///
/// No length comes from stat: the loop ends at end-of-file (a zero
/// read), at a reader stop, or past the retained-bytes backstop (see
/// `scopekit_heldfile::MAX_RETAINED_OBJECT_BYTES`) — the byte bound
/// is enforced at the read call itself, so a reader that never
/// reports end-of-file, or a file growing mid-read, fails the read
/// instead of growing the retention. Caller readers still enforce
/// their tighter spans first with their own messages (pin, scan and
/// discover allowances refuse past their span at the read call; the
/// reader is consulted before any byte is retained, so its refusal
/// wins ties). A bounding reader that refuses an empty allowance
/// must still let the terminating zero-read through: probe [`eof_at`]
/// before spending allowance and return `Ok(0)` at end-of-file, so
/// an exactly-spent allowance ends the read instead of refusing it
/// as a shortfall (and, on budgets that latch stops, instead of
/// latching a stop for a completed read). Interrupted reads retry up
/// to [`MAX_CONSECUTIVE_INTERRUPTED_READS`] consecutive interrupts;
/// short nonzero reads continue at the new offset; a reader
/// reporting more than it was offered is clamped to what it was
/// offered. Forwarded to `scopekit_heldfile::read_object_bytes_with`;
/// bytes and reasons are identical.
#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes_with(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<Vec<u8>, String> {
    scopekit_heldfile::read_object_bytes_with(file, reader)
        .map_err(|error| error.reason().to_owned())
}

/// The digesting whole-object read: same bound and reader contract
/// as [`read_object_bytes_with`], plus a SHA-256 over the retained
/// bytes for the caller's file identity. Forwarded to
/// `scopekit_heldfile::read_object_bytes_with_digest`; bytes, digests
/// and reasons are identical.
#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes_with_digest(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    scopekit_heldfile::read_object_bytes_with_digest(file, reader)
        .map_err(|error| error.reason().to_owned())
}

#[cfg(feature = "identify")]
fn unavailable(note: String) -> ObjectIdentity {
    ObjectIdentity {
        kind: IdentityKind::Unavailable,
        value: None,
        sha256: None,
        reusable: false,
        note: Some(note),
    }
}

/// Renders bytes as lowercase hex. Forwarded to `scopekit_heldfile::hex`.
#[cfg(feature = "identify")]
pub fn hex(bytes: &[u8]) -> String {
    scopekit_heldfile::hex(bytes)
}

/// The pre-6.8 overlayfs maps-identity split, and its exact fallback.
///
/// Before 6.8, overlayfs installs the real (backing) file in the VMA, so
/// `/proc/<pid>/maps` prints the backing `s_dev:i_ino` while the opened fd —
/// resolved through mountinfo — names the overlay device. Both name the same
/// physical file, yet every maps-key-vs-opened-fd comparison refuses it.
/// Since 6.8 maps prints the overlay identity and the keys agree.
///
/// The self-mapping identity probe closes the split without weakening the
/// proof: when the keys differ and the fd is on overlayfs, mmap one page of
/// the already-opened fd (`PROT_READ`, `MAP_PRIVATE`, never `PROT_EXEC`),
/// read this process's own `/proc/self/maps` line for that address, and
/// accept iff the kernel-rendered `(device, inode)` exactly equals the
/// target's maps key. The same kernel code produces both lines, so the
/// accept is exact physical identity, not a heuristic. Every other outcome —
/// non-overlay, unmappable, probe failure, mismatch — refuses exactly as
/// before, with the caller's own message unchanged.
///
/// One implementation serves the observer and `p11scope-discover`: the trait
/// and seam, the real mmap probe, and the bounded maps reader with its
/// parser all live here. Budget accounting is the caller's: the observer
/// passes a thin adapter over `CaptureWorkBudget` (identical charging), the
/// helper passes [`UnboundedProbeBudget`].
#[cfg(feature = "identify")]
pub const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;
/// Btrfs `f_type`: files reached directly (not through overlay) whose
/// mount-table device can differ from the maps-rendered device, like the
/// overlay split, so the same self-mapping proof applies.
#[cfg(feature = "identify")]
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;

/// The accounting surface the probe's `/proc/self/maps` read charges,
/// re-exported from the shared owner: the observer adapts
/// `CaptureWorkBudget` 1:1 (deadline, per-chunk and per-line units,
/// bytes); the helper has no budget and passes
/// [`UnboundedProbeBudget`]. The 1 MiB single-line cap and stop-at-match
/// bound apply in both. See `scopekit_heldfile::budget`, which re-exports
/// `scopekit_credit::probe`.
#[cfg(feature = "identify")]
pub use scopekit_heldfile::{ProbeBudget, UnboundedProbeBudget};

#[cfg(feature = "identify")]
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
    ) -> Option<ObjectKey>;
}

/// [`SelfMappingProbe`] against the live kernel.
#[cfg(feature = "identify")]
pub struct KernelSelfMappingProbe;

#[cfg(feature = "identify")]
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
    ) -> Option<ObjectKey> {
        kernel_maps_key_for(file, budget)
    }
}
#[cfg(feature = "identify")]
pub use crate::identity::proof_gaps::{ProofGapReason, proof_gap_reason};
